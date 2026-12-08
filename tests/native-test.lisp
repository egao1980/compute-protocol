(in-package #:compute-protocol/tests)

(defun %unix-p ()
  (uiop:os-unix-p))

(deftest native-echo-hi
  (if (not (%unix-p))
      (skip "unix echo")
      (let* ((backend (compute-protocol:make-native-process-backend))
             (result (compute-protocol:run-sandboxed
                      backend
                      (compute-protocol:make-sandbox-spec
                       :command '("echo" "hi")))))
        (ok (compute-protocol:sandbox-result-p result))
        (ok (zerop (compute-protocol:sandbox-result-exit-code result)))
        (ok (search "hi" (compute-protocol:sandbox-result-stdout result))))))

(deftest native-timeout-signals
  (if (not (%unix-p))
      (skip "unix sleep")
      (ok (signals (compute-protocol:run-sandboxed
                    (compute-protocol:make-native-process-backend)
                    (compute-protocol:make-sandbox-spec
                     :command '("sleep" "5")
                     :wall-clock 0.2))
                   'compute-protocol:sandbox-timeout))))

(deftest native-network-allow
  (if (not (%unix-p))
      (skip "unix echo")
      (let ((result (compute-protocol:run-sandboxed
                     (compute-protocol:make-native-process-backend)
                     (compute-protocol:make-sandbox-spec
                      :command '("echo" "hi")
                      :network :allow))))
        (ok (search "hi" (compute-protocol:sandbox-result-stdout result))))))

(deftest native-network-denied
  (ok (signals (compute-protocol:run-sandboxed
                (compute-protocol:make-native-process-backend :deny-network-p t)
                (compute-protocol:make-sandbox-spec
                 :command '("echo" "hi")
                 :network :allow))
               'compute-protocol:sandbox-denied)))

(deftest native-network-policy-denied
  (ok (signals (compute-protocol:run-sandboxed
                (compute-protocol:make-native-process-backend :deny-network-p t)
                (compute-protocol:make-sandbox-spec
                 :command '("echo" "hi")
                 :network (compute-protocol:make-sandbox-network-policy
                           :egress (list (compute-protocol:make-egress-rule
                                          :host "example.com"
                                          :port 443)))))
               'compute-protocol:sandbox-denied)))

(deftest native-code-denied-without-allow-lisp
  (ok (signals (compute-protocol:run-sandboxed
                (compute-protocol:make-native-process-backend)
                (compute-protocol:make-sandbox-spec
                 :code "(write-string \"hi\")"
                 :runtime :sbcl))
               'compute-protocol:sandbox-denied)))

(deftest native-trusted-only-default
  (ok (compute-protocol:native-trusted-only-p
       (compute-protocol:make-native-process-backend))))

(deftest with-sandbox-reuses-spec
  (if (not (%unix-p))
      (skip "unix echo")
      (compute-protocol:with-sandbox
          (session (compute-protocol:make-native-process-backend)
                   (compute-protocol:make-sandbox-spec :command '("echo" "hi")))
        (ok (compute-protocol:sandbox-session-p session))
        (let ((result (compute-protocol:run-sandboxed session nil)))
          (ok (search "hi" (compute-protocol:sandbox-result-stdout result)))))))

;;; #12: the native backend runs through process-protocol (process group,
;;; concurrent output drain, environment merged by default).

(defun %group-kill-p ()
  (process-protocol:supports-p
   :process-group :backend (process-backend-uiop:make-uiop-process-backend)))

(defun %pid-alive-p (pid)
  "PID is a running process. A zombie counts as gone: in a CI job container
nothing reaps an orphan, so a killed grandchild stays a zombie."
  (let ((stat (string-trim '(#\Space #\Newline)
                           (uiop:run-program (list "ps" "-o" "stat=" "-p" (princ-to-string pid))
                                             :output :string :ignore-error-status t))))
    (and (plusp (length stat)) (char/= #\Z (char stat 0)))))

(deftest native-timeout-kills-the-tree
  (if (not (and (%unix-p) (%group-kill-p)))
      (skip "process-group kill (Unix, SBCL)")
      (uiop:with-temporary-file (:pathname pidfile :prefix "cp-pid")
        (let* ((script (format nil "sleep 30 & echo $! > '~a'; wait"
                               (uiop:native-namestring pidfile)))
               (start (get-internal-real-time))
               (got (handler-bind ((compute-protocol:sandbox-timeout
                                     (lambda (c)
                                       (declare (ignore c))
                                       (invoke-restart 'compute-protocol:abort-execution))))
                      (compute-protocol:run-sandboxed
                       (compute-protocol:make-native-process-backend)
                       (compute-protocol:make-sandbox-spec
                        :command (list "sh" "-c" script) :wall-clock 1))))
               (elapsed (/ (- (get-internal-real-time) start)
                           internal-time-units-per-second))
               (pid (ignore-errors
                     (parse-integer (uiop:read-file-string pidfile) :junk-allowed t))))
          (ok (null got) "the run timed out")
          (ok (< elapsed 10) (format nil "returned near the deadline (~,1fs)" elapsed))
          (ok (integerp pid) "the grandchild wrote its pid")
          (when (integerp pid)
            (sleep 0.2)
            (ng (%pid-alive-p pid) "the grandchild is gone"))))))

(deftest native-env-merges-by-default
  (if (not (%unix-p))
      (skip "unix sh")
      (let* ((result (compute-protocol:run-sandboxed
                      (compute-protocol:make-native-process-backend)
                      (compute-protocol:make-sandbox-spec
                       :command '("sh" "-c" "printf '%s|%s' \"$STACK_X\" \"$PATH\"")
                       :env '(("STACK_X" . "one")))))
             (out (compute-protocol:sandbox-result-stdout result)))
        (ok (eq :merge (compute-protocol:sandbox-spec-env-mode
                        (compute-protocol:make-sandbox-spec))))
        (ok (uiop:string-prefix-p "one|" out) out)
        (ok (> (length out) (length "one|")) "PATH is inherited"))))

(deftest-parametrize native-env-modes
    ((timeout)
     :ids ("no-timeout" "timeout")
     (nil)
     (30))
  (if (not (%unix-p))
      (skip "unix env")
      (let ((result (compute-protocol:run-sandboxed
                     (compute-protocol:make-native-process-backend)
                     (compute-protocol:make-sandbox-spec
                      :command '("/usr/bin/env")
                      :env '(("STACK_X" . "one"))
                      :env-mode :replace
                      :wall-clock timeout))))
        (ok (equal (format nil "STACK_X=one~%")
                   (compute-protocol:sandbox-result-stdout result))
            ":replace: the child sees :env only"))))

(deftest native-env-mode-checked
  (ok (signals (compute-protocol:make-sandbox-spec :command '("true") :env-mode :bogus)
               'compute-protocol:compute-error)))

(deftest-parametrize native-large-output
    ((timeout)
     :ids ("no-timeout" "timeout")
     (nil)
     (60))
  (if (not (%unix-p))
      (skip "unix sh")
      (let ((result (compute-protocol:run-sandboxed
                     (compute-protocol:make-native-process-backend)
                     (compute-protocol:make-sandbox-spec
                      :command '("sh" "-c" "head -c 1048576 /dev/zero | tr '\\000' a; echo done >&2")
                      :wall-clock timeout))))
        (ok (eql 0 (compute-protocol:sandbox-result-exit-code result)))
        (ok (= 1048576 (length (compute-protocol:sandbox-result-stdout result))) "1 MiB of stdout")
        (ok (equal (format nil "done~%") (compute-protocol:sandbox-result-stderr result))))))
