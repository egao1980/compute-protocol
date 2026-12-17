(in-package #:compute-protocol)

;;; TRUSTED-ONLY. This backend does not isolate: no mount namespace, no
;;; network jail, no packet filter, no cgroup limits. Wall-clock is still
;;; enforced. A SANDBOX-NETWORK-POLICY is recorded on the spec only —
;;; native never filters host/port. Isolation is a backend property.

(defclass native-process-backend (compute-backend)
  ((trusted-only-p :initarg :trusted-only-p :reader native-trusted-only-p
                   :initform t)
   (deny-network-p :initarg :deny-network-p :reader native-deny-network-p
                   :initform nil)
   (deny-mounts-p :initarg :deny-mounts-p :reader native-deny-mounts-p
                  :initform nil))
  (:documentation
   "Trusted-only colocated backend. Does NOT isolate the child process.
TRUSTED-ONLY-P defaults to T. CPU/memory/network/mounts are not enforced
unless DENY-NETWORK-P / DENY-MOUNTS-P is set. :allow and a
SANDBOX-NETWORK-POLICY remain trusted-only: packets are not filtered.
DENY-NETWORK-P signals SANDBOX-DENIED for :allow and for a policy object.
Wall-clock is always honored."))

(defun make-native-process-backend (&key (trusted-only-p t)
                                      deny-network-p
                                      deny-mounts-p)
  (make-instance 'native-process-backend
                 :trusted-only-p trusted-only-p
                 :deny-network-p deny-network-p
                 :deny-mounts-p deny-mounts-p))

(defun use-native-process-backend (&rest args)
  (setf *compute-backend* (apply #'make-native-process-backend args)))

(defun %string-list (xs)
  (mapcar (lambda (x)
            (etypecase x
              (string x)
              (pathname (uiop:native-namestring x))
              (symbol (string x))
              (character (string x))
              (integer (princ-to-string x))))
          xs))

(defun %to-string (x)
  (cond
    ((stringp x) x)
    ((null x) "")
    ((and (vectorp x)
          (plusp (length x))
          (integerp (aref x 0)))
     (map 'string #'code-char x))
    ((and (vectorp x) (or (zerop (length x)) (characterp (aref x 0))))
     (coerce x 'string))
    (t (princ-to-string x))))

(defun %env-name (key)
  (etypecase key
    (string key)
    (symbol (symbol-name key))))

;;; Processes go through PROCESS-PROTOCOL:RUN (#12): the bound
;;; *PROCESS-BACKEND*, else a PROCESS-BACKEND-UIOP backend. The child leads its
;;; own process group (a job object on Windows) when the backend can do that,
;;; so a timeout kills its whole tree; output is drained while the child runs.

(defun %env-pairs (alist)
  "ALIST of (name . value) → (\"NAME\" . \"value\") pairs; a NIL value unsets."
  (mapcar (lambda (pair)
            (cons (%env-name (car pair))
                  (and (cdr pair) (princ-to-string (cdr pair)))))
          alist))

(defun %host-directory (directory)
  "DIRECTORY (a native namestring or pathname) as a directory pathname, or NIL."
  (when directory
    (uiop:ensure-directory-pathname
     (if (stringp directory) (uiop:parse-native-namestring directory) directory))))

(defun %process-backend ()
  (or process-protocol:*process-backend*
      (process-backend-uiop:make-uiop-process-backend)))

(defun %invoke-process (argv &key env (env-mode :merge) timeout directory input
                               (output-limit *default-output-limit*))
  "Run ARGV to the end → (values exit-code stdout stderr truncated). TIMEOUT seconds
exceeded → the first value is :TIMEOUT and the process tree is gone. OUTPUT-LIMIT:
bytes kept per stream (NIL: all); TRUNCATED lists the streams cut."
  (let* ((backend (%process-backend))
         (group (and (process-protocol:backend-supports-p backend :process-group) t)))
    (handler-case
        (multiple-value-bind (code out err truncated)
            (process-protocol:run argv
                                  :backend backend
                                  :output :string
                                  :error-output :string
                                  :env (%env-pairs env)
                                  :env-mode env-mode
                                  :directory directory
                                  :input input
                                  :process-group group
                                  :output-limit output-limit
                                  :timeout timeout)
          (values code (%to-string out) (%to-string err) truncated))
      ;; Unwinding out of RUN killed the child (its tree with a process group).
      (process-protocol:process-timeout-error () (values :timeout "" "" nil)))))

(defun %check-native-policy (backend spec)
  (when (and (sandbox-spec-code spec)
             (not (sandbox-spec-allow-lisp-p spec)))
    (error 'sandbox-denied
           :spec spec
           :policy :lisp
           :message "native backend refuses :code unless :allow-lisp t"))
  (let ((network (sandbox-spec-network spec)))
    (when (and (native-deny-network-p backend)
               (or (eq network :allow)
                   (sandbox-network-policy-p network)))
      (error 'sandbox-denied
             :spec spec
             :policy :network
             :message "network is denied by native-process-backend")))
  (when (and (sandbox-spec-mounts spec)
             (native-deny-mounts-p backend))
    (error 'sandbox-denied
           :spec spec
           :policy :mount
           :message "mounts are denied by native-process-backend")))

(defun %lisp-argv (spec path)
  (let ((rt (sandbox-spec-runtime spec))
        (file (uiop:native-namestring path)))
    (cond
      ((eq rt :ros)
       (list "ros" "--" file))
      ((and (stringp rt)
            (or (string-equal rt "ros")
                (search "ros" rt :test #'char-equal)))
       (list rt "--" file))
      (t
       (list "sbcl" "--script" file)))))

(defun %spec-argv (spec)
  (cond
    ((sandbox-spec-command spec)
     (%string-list (sandbox-spec-command spec)))
    ((sandbox-spec-code spec)
     (error 'compute-error
            :spec spec
            :message "internal: code path must write a temp file first"))
    (t
     (error 'compute-error
            :spec spec
            :message "sandbox-spec needs :command or :code"))))

(defun %run-argv-with-limits (spec argv)
  (let ((limit (sandbox-spec-wall-clock spec))
        (env (sandbox-spec-env spec)))
    (tagbody
      retry
      (return-from %run-argv-with-limits
        (multiple-value-bind (code out err truncated)
            (%invoke-process argv :env env :env-mode (sandbox-spec-env-mode spec)
                                  :timeout limit
                                  :directory (%host-directory (sandbox-spec-directory spec))
                                  :input (sandbox-spec-input spec)
                                  :output-limit (or (sandbox-spec-output-limit spec)
                                                    *default-output-limit*))
          (if (eq code :timeout)
              (let ((extra
                      (restart-case
                          (error 'sandbox-timeout
                                 :spec spec
                                 :limit limit
                                 :message "wall-clock limit exceeded")
                        (compute-protocol:extend-limit (seconds)
                          :report "Extend the wall-clock limit and retry"
                          :interactive (lambda ()
                                         (format *query-io* "Additional seconds: ")
                                         (force-output *query-io*)
                                         (list (read *query-io*)))
                          seconds)
                        (compute-protocol:abort-execution ()
                          :report "Abort sandbox execution"
                          (return-from %run-argv-with-limits nil))
                        (abort ()
                          :report "Abort sandbox execution"
                          (return-from %run-argv-with-limits nil)))))
                (setf limit (+ (or limit 0) extra))
                (go retry))
              (make-sandbox-result
               :exit-code code
               :stdout out
               :stderr err
               :truncated truncated
               :artifacts (sandbox-spec-artifacts spec))))))))

(defun %run-lisp-code (spec)
  (let ((code (sandbox-spec-code spec)))
    (uiop:with-temporary-file (:pathname path :stream stream :type "lisp" :keep t)
      (write-string code stream)
      (finish-output stream)
      (close stream)
      (unwind-protect
           (%run-argv-with-limits spec (%lisp-argv spec path))
        (ignore-errors (delete-file path))))))

(defmethod run-sandboxed ((backend native-process-backend) spec)
  (let ((spec (coerce-sandbox-spec spec)))
    (%check-native-policy backend spec)
    (cond
      ((sandbox-spec-command spec)
       (%run-argv-with-limits spec (%spec-argv spec)))
      ((sandbox-spec-code spec)
       (%run-lisp-code spec))
      (t
       (error 'compute-error
              :spec spec
              :message "sandbox-spec needs :command or :code")))))
