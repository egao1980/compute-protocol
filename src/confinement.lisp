(in-package #:compute-protocol)

;;; R4d-0 — confinement of one command (brief: cl-stack
;;; docs/capabilities/confinement.md). A CONFINEMENT is a value: which
;;; directories a command may write, what it may read, its network, its
;;; environment and its limits. A CONFINING-BACKEND turns it into a launch
;;; (CONFINE-COMMAND → CONFINED-LAUNCH: argv + env + directory) that any
;;; launcher runs — process-protocol, a pty, the supervisor. The kernel
;;; mechanism (Seatbelt, Landlock, namespaces) is the backend's; the policy,
;;; its checks, the environment scrub and the reference decision model
;;; (CONFINEMENT-DECIDE) are here.
;;;
;;; Given: constants, the CONFINEMENT class with its constructor and
;;; validation, DEFAULT-DENY-READ, the backend classes and capability GFs,
;;; the model backend's capability methods and BACKEND-CONFINE-ARGV, the
;;; CONFINED-LAUNCH class, WITH-CONFINED-LAUNCH. Implemented here (R4d-0a):
;;; everything else in this file.

;;; Constants

(defparameter +confinement-features+
  '(:filesystem :read-system :deny-read
    :network-none :network-allow :network-ports :network-hosts
    :cpu-limit :memory-limit :file-size-limit :process-limit
    :terminal)
  "Every feature a confinement can need, in the order CONFINEMENT-REQUIREMENTS
and CONFINEMENT-UNSUPPORTED-MISSING list them.
  :FILESYSTEM     writes only under WRITABLE (every confinement needs it)
  :READ-SYSTEM    READ :SYSTEM — reads only under WRITABLE, READABLE, SYSTEM-READ-PATHS
  :DENY-READ      READ :ALL with a non-empty DENY-READ (subtracting from read-all)
  :NETWORK-NONE   NETWORK :NONE      :NETWORK-ALLOW  NETWORK :ALLOW
  :NETWORK-PORTS  a policy whose egress rules all have host \"*\" (port allowlist)
  :NETWORK-HOSTS  a policy naming a host (needs a filtering proxy)
  :CPU-LIMIT :MEMORY-LIMIT :FILE-SIZE-LIMIT :PROCESS-LIMIT  the limit is set
  :TERMINAL       TERMINAL is set: that one terminal device (and /dev/tty) is
                  open to the command, no other (0.6.0)")

(defparameter +default-env-allow+
  (append '("HOME" "LANG" "LC_*" "LOGNAME" "PATH" "SHELL" "TERM" "TZ" "USER")
          (when (uiop:os-windows-p)
            '("APPDATA" "COMSPEC" "LOCALAPPDATA" "NUMBER_OF_PROCESSORS" "OS" "PATHEXT"
              "PROCESSOR_ARCHITECTURE" "PROGRAMDATA" "SYSTEMDRIVE" "SYSTEMROOT" "TEMP"
              "TMP" "USERPROFILE" "WINDIR")))
  "Names kept by ENV-MODE :SCRUB. A name ending in * keeps every variable with
that prefix. On Windows the names a process needs to start are kept too, and names
compare case-insensitively.")

(defparameter +default-deny-read+
  '(".ssh/" ".aws/" ".gnupg/" ".netrc" ".config/gh/" ".docker/" ".kube/"
    ".azure/" ".config/gcloud/" ".npmrc" ".pypirc" ".git-credentials")
  "Credential locations under the user's home that DENY-READ :DEFAULT hides.")

(defparameter +device-paths+
  '("/dev/null" "/dev/zero" "/dev/random" "/dev/urandom")
  "Unix device files every confinement may read and write (no other writes
outside WRITABLE). Ignored on Windows. No terminal (0.6.0): /dev/tty and the
pty slaves are the user's terminals (compute-backend-seatbelt#4); a confinement
opens one with TERMINAL.")

(defvar *default-wall-clock* 3600
  "Seconds RUN-CONFINED allows when neither the call nor the confinement sets a
WALL-CLOCK (0.6.0). NIL: no limit.")

;;; The policy value

(defclass confinement ()
  ((writable :initarg :writable :reader confinement-writable :initform nil
             :documentation "Absolute directory pathnames, read-write with everything below.")
   (readable :initarg :readable :reader confinement-readable :initform nil
             :documentation "Absolute pathnames (files or directories), read-only.")
   (read :initarg :read :reader confinement-read :initform :all
         :documentation ":ALL (everything readable except DENY-READ) or :SYSTEM
\(only WRITABLE, READABLE, SYSTEM-READ-PATHS, the launch tmp and +DEVICE-PATHS+).")
   (deny-read :initarg :deny-read :reader confinement-deny-read :initform nil
              :documentation "Absolute pathnames never read nor written, whatever else allows it.")
   (network :initarg :network :reader confinement-network :initform :none
            :documentation ":NONE, :ALLOW or a SANDBOX-NETWORK-POLICY.")
   (env-mode :initarg :env-mode :reader confinement-env-mode :initform :scrub
             :documentation ":SCRUB (keep ENV-ALLOW names only) or :INHERIT.")
   (env-allow :initarg :env-allow :reader confinement-env-allow :initform nil)
   (env :initarg :env :reader confinement-env :initform nil
        :documentation "Alist (name . value) applied after the scrub; a NIL value unsets.")
   (tmp :initarg :tmp :reader confinement-tmp :initform :private
        :documentation ":PRIVATE (a fresh writable temp directory per launch, TMPDIR points
at it, removed on release), :SHARED (the system temp directory is writable),
:NONE (no temp directory).")
   (cpu-limit :initarg :cpu-limit :reader confinement-cpu-limit :initform nil
              :documentation "CPU seconds, or NIL.")
   (memory-limit :initarg :memory-limit :reader confinement-memory-limit :initform nil
                 :documentation "Bytes of address space, or NIL.")
   (file-size-limit :initarg :file-size-limit :reader confinement-file-size-limit :initform nil
                    :documentation "Bytes per written file, or NIL.")
   (process-limit :initarg :process-limit :reader confinement-process-limit :initform nil
                  :documentation "Processes, or NIL.")
   (wall-clock :initarg :wall-clock :reader confinement-wall-clock :initform nil
               :documentation "Seconds. Enforced by the launcher (RUN-CONFINED, the
supervisor), never a backend feature.")
   (terminal :initarg :terminal :reader confinement-terminal :initform nil
             :documentation "NIL, or the device path (a string under /dev/) of the terminal the
launcher made for this command, e.g. a pty slave. Only that terminal and /dev/tty
are open to the command; without it no terminal is (0.6.0). /dev/tty names the
controlling terminal, so the launcher must start the command in a new session
with TERMINAL as its controlling terminal (what pty spawners do); otherwise
/dev/tty would be the host's terminal."))
  (:documentation "What one command may touch. Immutable; build with MAKE-CONFINEMENT."))

(defun confinement-p (object)
  (typep object 'confinement))

(defmethod print-object ((c confinement) stream)
  (print-unreadable-object (c stream :type t)
    (format stream "~{~a~^ ~} read ~(~s~) network ~(~s~)"
            (mapcar #'uiop:native-namestring (confinement-writable c))
            (confinement-read c)
            (let ((n (confinement-network c))) (if (keywordp n) n :policy)))))

(defun %invalid (field value message)
  (error 'invalid-confinement :field field :value value :message message))

(defun %absolute-pathname (field x &key directory)
  "X (string or pathname) as an absolute pathname; DIRECTORY forces directory form."
  (let ((p (etypecase x
             (pathname x)
             (string (if (zerop (length x))
                         (%invalid field x "empty path")
                         (uiop:parse-native-namestring x))))))
    (unless (uiop:absolute-pathname-p p)
      (%invalid field x "not an absolute path"))
    (if directory (uiop:ensure-directory-pathname p) p)))

(defun %path-list (field xs &key directory)
  (unless (listp xs)
    (%invalid field xs "not a list"))
  (mapcar (lambda (x)
            (unless (or (stringp x) (pathnamep x))
              (%invalid field x "not a string or pathname"))
            (%absolute-pathname field x :directory directory))
          xs))

(defun default-deny-read (&optional (home (user-homedir-pathname)))
  "+DEFAULT-DENY-READ+ merged with HOME, as absolute pathnames."
  (mapcar (lambda (rel) (merge-pathnames (uiop:parse-unix-namestring rel) home))
          +default-deny-read+))

(defun %limit (field x &key real)
  (cond ((null x) nil)
        ((and real (realp x) (plusp x)) x)
        ((and (integerp x) (plusp x)) x)
        (t (%invalid field x (if real "not a positive number" "not a positive integer")))))

(defun terminal-device-name-p (x)
  "True when X is a string naming a terminal device: /dev/tty followed by letters
and digits (/dev/ttys003, /dev/tty1, /dev/ttyS0), or /dev/pts/N. Only letters,
digits and / can appear, so the name is safe in any profile language."
  (and (stringp x)
       (every (lambda (c) (or (char= c #\/) (and (char< c (code-char 128)) (alphanumericp c)))) x)
       (or (and (> (length x) 8) (uiop:string-prefix-p "/dev/tty" x)
                (not (find #\/ x :start 8)))
           (and (> (length x) 9) (uiop:string-prefix-p "/dev/pts/" x)
                (every #'digit-char-p (subseq x 9))))))

(defun %terminal-device-ns-p (ns)
  "NS (a physical namestring) is a terminal device: /dev/tty, /dev/tty…, /dev/pts/…,
/dev/console."
  (or (string= ns "/dev/tty") (string= ns "/dev/console")
      (terminal-device-name-p ns)
      (uiop:string-prefix-p "/dev/pts/" ns)))

(defun make-confinement (&key writable readable (read :all) (deny-read :default)
                           (network :none) (env-mode :scrub)
                           (env-allow +default-env-allow+) env (tmp :private)
                           cpu-limit memory-limit file-size-limit process-limit
                           wall-clock terminal)
  "A CONFINEMENT. WRITABLE: directories (read-write). READABLE: paths (read-only).
READ :ALL | :SYSTEM. DENY-READ: paths, or :DEFAULT (DEFAULT-DENY-READ). NETWORK
:NONE | :ALLOW | SANDBOX-NETWORK-POLICY. ENV-MODE :SCRUB | :INHERIT. ENV-ALLOW:
names (\"LC_*\" = prefix). ENV: alist overrides. TMP :PRIVATE | :SHARED | :NONE.
Limits: positive integers (WALL-CLOCK: positive seconds) or NIL. TERMINAL: NIL or
the terminal device the launcher made (see TERMINAL-DEVICE-NAME-P). Paths must be
absolute; they are resolved (symlinks) at launch, not here. Anything else →
INVALID-CONFINEMENT naming the field."
  (unless (member read '(:all :system)) (%invalid :read read "want :all or :system"))
  (unless (%valid-sandbox-network-p network)
    (%invalid :network network "want :none, :allow or a sandbox-network-policy"))
  (unless (member env-mode '(:scrub :inherit)) (%invalid :env-mode env-mode "want :scrub or :inherit"))
  (unless (member tmp '(:private :shared :none)) (%invalid :tmp tmp "want :private, :shared or :none"))
  (unless (and (listp env-allow) (every #'stringp env-allow))
    (%invalid :env-allow env-allow "want a list of strings"))
  (unless (and (listp env)
               (every (lambda (e) (and (consp e) (stringp (car e))
                                       (or (null (cdr e)) (stringp (cdr e)))))
                      env))
    (%invalid :env env "want an alist of (name . value-or-nil)"))
  (unless (or (null terminal) (terminal-device-name-p terminal))
    (%invalid :terminal terminal "want NIL or a terminal device path such as /dev/ttys003 or /dev/pts/3"))
  (make-instance 'confinement
                 :writable (%path-list :writable writable :directory t)
                 :readable (%path-list :readable readable)
                 :read read
                 :deny-read (if (eq deny-read :default)
                                (default-deny-read)
                                (%path-list :deny-read deny-read))
                 :network network
                 :env-mode env-mode
                 :env-allow (copy-list env-allow)
                 :env (copy-alist env)
                 :tmp tmp
                 :cpu-limit (%limit :cpu-limit cpu-limit)
                 :memory-limit (%limit :memory-limit memory-limit)
                 :file-size-limit (%limit :file-size-limit file-size-limit)
                 :process-limit (%limit :process-limit process-limit)
                 :wall-clock (%limit :wall-clock wall-clock :real t)
                 :terminal (and terminal (copy-seq terminal))))

;;; Backends and their capabilities

(defclass confining-backend (compute-backend) ()
  (:documentation "A backend that confines commands: CONFINEMENT-FEATURES,
CONFINEMENT-AVAILABLE-P and BACKEND-CONFINE-ARGV are its protocol. RUN-SANDBOXED
on it runs the spec's :COMMAND under the spec's :CONFINEMENT."))

(defgeneric confinement-features (backend)
  (:documentation "The subset of +CONFINEMENT-FEATURES+ BACKEND enforces on this machine.
Non-confining backends (native, podman today): NIL.")
  (:method ((backend t)) (declare (ignore backend)) nil))

(defun confinement-supports-p (backend feature)
  "True when BACKEND enforces FEATURE."
  (and (member feature (confinement-features backend)) t))

(defgeneric confinement-available-p (backend)
  (:documentation "→ (values available-p reason). REASON (a string) says why not.")
  (:method ((backend t))
    (declare (ignore backend))
    (values nil "not a confining backend")))

(defgeneric backend-confine-argv (backend confinement argv directory tmp)
  (:documentation "The backend's part of CONFINE-COMMAND. CONFINEMENT is resolved
\(RESOLVE-CONFINEMENT) and already checked; ARGV a list of strings; DIRECTORY the
physical start directory; TMP the launch's private temp directory or NIL.
→ (values argv extra-env cleanups): the argv to exec instead (e.g. a sandbox-exec
prefix), an alist added to the environment last, and a list of functions of no
arguments that RELEASE-CONFINED-LAUNCH calls (temp profile files …)."))

(defclass model-confinement-backend (confining-backend)
  ((features :initarg :features :reader model-backend-features
             :initform (copy-list +confinement-features+)))
  (:documentation "THE REFERENCE MODEL, NOT A SANDBOX. Claims FEATURES and runs the argv
unchanged (adds STACK_COMPUTE_CONFINEMENT=model to the environment). Its use is
tests: launch plumbing, the environment scrub, the supervisor's compute executor,
and the confinement suite's in-process probe, which decides every operation with
CONFINEMENT-DECIDE (see compute-protocol/confinement-suite)."))

(defun make-model-confinement-backend (&key (features +confinement-features+))
  (make-instance 'model-confinement-backend :features (copy-list features)))

(defmethod confinement-features ((backend model-confinement-backend))
  (copy-list (model-backend-features backend)))

(defmethod confinement-available-p ((backend model-confinement-backend))
  (values t nil))

(defmethod backend-confine-argv ((backend model-confinement-backend) confinement argv directory tmp)
  (declare (ignore confinement directory tmp))
  (values (copy-list argv) (list (cons "STACK_COMPUTE_CONFINEMENT" "model")) nil))

;;; The policy, checked and decided

(defun confinement-requirements (confinement)
  "The features CONFINEMENT needs, in +CONFINEMENT-FEATURES+ order: :FILESYSTEM always;
:READ-SYSTEM for READ :SYSTEM; :DENY-READ for READ :ALL with a non-empty DENY-READ;
one network feature (:NETWORK-NONE, :NETWORK-ALLOW, or for a policy :NETWORK-HOSTS
when any rule names a host other than \"*\", else :NETWORK-PORTS); each limit that is set."
  (let* ((c confinement)
         (network (confinement-network c))
         (need (list :filesystem
                     (case network
                       (:none :network-none)
                       (:allow :network-allow)
                       (t (if (some (lambda (rule) (string/= "*" (egress-rule-host rule)))
                                    (sandbox-network-policy-egress network))
                              :network-hosts
                              :network-ports))))))
    (when (eq (confinement-read c) :system) (push :read-system need))
    (when (and (eq (confinement-read c) :all) (confinement-deny-read c)) (push :deny-read need))
    (when (confinement-cpu-limit c) (push :cpu-limit need))
    (when (confinement-memory-limit c) (push :memory-limit need))
    (when (confinement-file-size-limit c) (push :file-size-limit need))
    (progn
      (when (confinement-process-limit c) (push :process-limit need))
      (when (confinement-terminal c) (push :terminal need)))
    (remove-if-not (lambda (feature) (member feature need)) +confinement-features+)))

(defun check-confinement (backend confinement)
  "→ the confinement BACKEND will run: CONFINEMENT, or the one a USE-VALUE restart gave
\(checked again). Unavailable backend → CONFINEMENT-UNAVAILABLE. A requirement the
backend lacks → CONFINEMENT-UNSUPPORTED (MISSING in feature order), restart USE-VALUE."
  (multiple-value-bind (available reason) (confinement-available-p backend)
    (unless available
      (error 'confinement-unavailable
             :backend backend
             :reason (if (stringp reason) reason "the backend cannot confine here"))))
  (loop
    (check-type confinement confinement)
    (let* ((features (confinement-features backend))
           (missing (remove-if (lambda (feature) (member feature features))
                               (confinement-requirements confinement))))
      (when (null missing)
        (return confinement))
      (restart-case (error 'confinement-unsupported :backend backend :missing missing)
        (use-value (other)
          :report "Use another confinement (it is checked again)."
          :interactive (lambda ()
                         (format *query-io* "Confinement (evaluated): ")
                         (force-output *query-io*)
                         (list (eval (read *query-io*))))
          (setf confinement other))))))

;;; Physical paths. Unix: a walk over native namestrings from /, each existing
;;; component replaced by its truename (symlinks resolved), .. taken from the
;;; physical parent, and the first missing component and everything after it
;;; appended lexically (nothing below a missing name exists, so a lexical ..
;;; there is exact).

(defun %ns (pathname)
  (uiop:native-namestring pathname))

(defun %dir-ns-p (ns)
  "NS names a directory: it ends in / (or \\ on Windows, where native namestrings use it)."
  (and (plusp (length ns))
       (let ((c (char ns (1- (length ns)))))
         (or (char= c #\/) (and (char= c #\\) (uiop:os-windows-p))))))

(defun %join-ns (acc part)
  (concatenate 'string acc (if (%dir-ns-p acc) "" "/") part))

(defun %parent-ns (acc)
  "The parent directory namestring of the physical namestring ACC."
  (let* ((s (string-right-trim "/" acc))
         (i (position #\/ s :from-end t)))
    (if (or (null i) (zerop i)) "/" (subseq s 0 (1+ i)))))

(defun %existing-physical (ns)
  "The truename namestring of NS (directory form for a directory), or NIL when NS does
not exist or cannot be examined."
  (ignore-errors
   (let ((p (uiop:parse-native-namestring ns)))
     (cond ((uiop:directory-exists-p (uiop:ensure-directory-pathname p))
            (%ns (uiop:ensure-directory-pathname (truename (uiop:ensure-directory-pathname p)))))
           ((uiop:file-exists-p p)
            (%ns (truename p)))))))

(defparameter *max-link-hops* 40
  "Dangling symlinks PHYSICAL-PATH follows before it takes the rest as written.")

(defun %dangling-link-target (ns)
  "The target (as stored) of NS when NS is a symlink whose target does not exist (or
a loop), else NIL. (SBCL's TRUENAME gives such a link back unresolved.)"
  #+(and sbcl (not win32))
  (handler-case
      (when (and (sb-posix:s-islnk (sb-posix:stat-mode (sb-posix:lstat ns)))
                 (handler-case (progn (sb-posix:stat ns) nil)
                   (sb-posix:syscall-error () t)))
        (sb-posix:readlink ns))
    (sb-posix:syscall-error () nil))
  #-(and sbcl (not win32))
  (progn ns nil))

(defun %physical-unix (ns)
  (let* ((ns (if (and (plusp (length ns)) (char= #\/ (char ns 0)))
                 ns
                 (%join-ns (%ns (uiop:getcwd)) ns)))
         (root (or (%existing-physical "/") "/"))
         (acc root)
         (parts (rest (uiop:split-string ns :separator "/")))
         (hops 0)
         (tail '())
         (last-part nil))
    (loop while parts
          do (let ((part (pop parts)))
               (setf last-part part)
               (cond ((or (string= part "") (string= part ".")))
                     ((string= part "..")
                      (if tail (pop tail) (setf acc (%parent-ns acc))))
                     (tail (push part tail))
                     (t (let* ((here (%join-ns acc part))
                               (link (and (< hops *max-link-hops*)
                                          (%dangling-link-target here)))
                               (next (and (null link) (%existing-physical here))))
                          (cond ;; A dangling link: decide on its target (#3), taken
                                ;; relative to the link's directory unless absolute.
                                ((and link (plusp (length link)))
                                 (incf hops)
                                 (when (char= #\/ (char link 0)) (setf acc root))
                                 (setf parts (append (uiop:split-string link :separator "/")
                                                     parts)))
                                (next (setf acc next))
                                (t (push part tail))))))))
    (let* ((out (if tail
                    (format nil "~a~{~a~^/~}" (%join-ns acc "") (reverse tail))
                    acc))
           (p (uiop:parse-native-namestring out)))
      (if (if tail
              (member last-part '("" "." "..") :test #'string=)
              (%dir-ns-p acc))
          (uiop:ensure-directory-pathname p)
          p))))

;;; Windows: Win32 path normalization takes . and .. lexically before the file
;;; system sees the path, so they are collapsed first (never above the root);
;;; then the longest existing prefix is replaced by its truename and the rest is
;;; appended as written. Both \ and / separate components. No :UP or :BACK
;;; survives, whatever the path's spelling or the Lisp's namestring parser (#20).

(defun %win-slashes (ns)
  (substitute #\\ #\/ ns))

(defun %win-root (ns)
  "NS (separators \\) split into its root (ending in \\: X:\\, \\\\server\\share\\,
\\\\?\\X:\\ ...) and the rest; a path without a root is taken against the current
directory."
  (flet ((after (start count)
           ;; the index just past the COUNT-th \ at or after START
           (let ((i start))
             (dotimes (k count i)
               (let ((j (position #\\ ns :start i)))
                 (unless j (return (length ns)))
                 (setf i (1+ j)))))))
    (let ((n (length ns)))
      (cond ((and (>= n 4) (member (subseq ns 0 4) '("\\\\?\\" "\\\\.\\") :test #'string=))
             ;; device path: \\?\X:\..., \\?\UNC\server\share\...
             (let* ((unc (and (>= n 8) (string-equal "UNC\\" ns :start2 4 :end2 8)))
                    (end (after 4 (if unc 3 1))))
               (values (%win-dir (subseq ns 0 end)) (subseq ns end))))
            ((and (>= n 2) (string= "\\\\" ns :end2 2))
             (let ((end (after 2 2)))
               (values (%win-dir (subseq ns 0 end)) (subseq ns end))))
            ((and (>= n 3) (alpha-char-p (char ns 0)) (char= #\: (char ns 1)) (char= #\\ (char ns 2)))
             (values (subseq ns 0 3) (subseq ns 3)))
            ((and (>= n 2) (alpha-char-p (char ns 0)) (char= #\: (char ns 1)))
             ;; drive-relative X:foo: against the current directory when it is on X:
             (let ((cwd (%win-slashes (%ns (uiop:getcwd)))))
               (if (char-equal (char cwd 0) (char ns 0))
                   (%win-root (concatenate 'string cwd (subseq ns 2)))
                   (values (concatenate 'string (subseq ns 0 2) "\\") (subseq ns 2)))))
            ((and (plusp n) (char= #\\ (char ns 0)))
             ;; \foo: the root of the current directory's drive
             (multiple-value-bind (root rest) (%win-root (%win-slashes (%ns (uiop:getcwd))))
               (declare (ignore rest))
               (values root (subseq ns 1))))
            (t (%win-root (concatenate 'string (%win-slashes (%ns (uiop:getcwd))) ns)))))))

(defun %win-dir (ns)
  (if (%dir-ns-p ns) ns (concatenate 'string ns "\\")))

(defun %physical-windows (ns)
  (let ((ns (%win-slashes ns)))
    (multiple-value-bind (root rest) (%win-root ns)
      (let* ((parts (uiop:split-string rest :separator "\\"))
             (last-part (car (last parts)))
             (dir-p (member last-part '("" "." "..") :test #'string=))
             (names '()))
        (dolist (part parts)
          (cond ((or (string= part "") (string= part ".")))
                ((string= part "..") (pop names))
                (t (push part names))))
        (setf names (nreverse names))
        (let ((acc (%win-slashes (or (%existing-physical root) root))))
          ;; the longest existing prefix, by truename
          (loop while (and names (%dir-ns-p acc))
                do (let ((next (%existing-physical (concatenate 'string acc (first names)))))
                     (if next
                         (setf acc (%win-slashes next)
                               names (rest names))
                         (return))))
          (let* ((out (cond ((null names) acc)
                            (t (format nil "~a~a~{~a~^\\~}"
                                       acc (if (%dir-ns-p acc) "" "\\") names))))
                 (p (uiop:parse-native-namestring out)))
            (if (or (and names dir-p) (and (null names) (%dir-ns-p acc)))
                (uiop:ensure-directory-pathname p)
                p)))))))

(defun physical-path (path)
  "PATH (absolute) with every symlink of its longest existing prefix resolved, . and ..
collapsed after resolution, the rest appended as written. A dangling symlink in the
path is followed to its target (SBCL, Unix; at most *MAX-LINK-HOPS*). An existing directory comes
back in directory form. (/tmp/x on macOS -> /private/tmp/x.) Windows: . and .. are
collapsed first, as Win32 does, and \\ and / both separate; no .. is left in the
result."
  (let ((ns (etypecase path
              (pathname (%ns path))
              (string path))))
    (if (uiop:os-windows-p)
        (%physical-windows ns)
        (%physical-unix ns))))

(defun %physical-directory (path)
  (uiop:ensure-directory-pathname (physical-path path)))

(defun %copy-confinement (c &key (writable (confinement-writable c))
                              (readable (confinement-readable c))
                              (deny-read (confinement-deny-read c))
                              (terminal (confinement-terminal c)))
  "A new CONFINEMENT like C, with the fields given (checked by MAKE-CONFINEMENT)."
  (make-confinement
   :writable writable
   :readable readable
   :read (confinement-read c)
   :deny-read deny-read
   :network (confinement-network c)
   :env-mode (confinement-env-mode c)
   :env-allow (confinement-env-allow c)
   :env (confinement-env c)
   :tmp (confinement-tmp c)
   :cpu-limit (confinement-cpu-limit c)
   :memory-limit (confinement-memory-limit c)
   :file-size-limit (confinement-file-size-limit c)
   :process-limit (confinement-process-limit c)
   :wall-clock (confinement-wall-clock c)
   :terminal terminal))

(defun resolve-confinement (confinement)
  "A new CONFINEMENT with WRITABLE, READABLE and DENY-READ physical (PHYSICAL-PATH).
A WRITABLE entry that is not an existing directory → INVALID-CONFINEMENT :WRITABLE.
Other fields are copied. Resolving twice changes nothing."
  (let ((c confinement))
    (%copy-confinement
     c
     :writable (mapcar (lambda (w)
                         (let ((p (physical-path w)))
                           (unless (uiop:directory-exists-p p)
                             (%invalid :writable w "not an existing directory"))
                           (uiop:ensure-directory-pathname p)))
                       (confinement-writable c))
     :readable (mapcar #'physical-path (confinement-readable c))
     :deny-read (mapcar #'physical-path (confinement-deny-read c)))))

(defun %lisp-directories ()
  "The running Lisp's runtime, core and home directories (pathnames)."
  (remove nil
          (list #+sbcl (uiop:pathname-directory-pathname sb-ext:*runtime-pathname*)
                #+sbcl (uiop:pathname-directory-pathname sb-ext:*core-pathname*)
                ;; SBCL_HOME only names this image's home on SBCL (elsewhere it may be
                ;; inherited from whatever started us).
                #+sbcl (let ((home (uiop:getenv "SBCL_HOME")))
                         (and home (plusp (length home))
                              (uiop:ensure-directory-pathname (uiop:parse-native-namestring home))))
                (let ((f (find-symbol "LISP-IMPLEMENTATION-DIRECTORY" '#:uiop)))
                  (and f (fboundp f) (ignore-errors (funcall f)))))))

(defun %system-candidate (candidate)
  "CANDIDATE (namestring or pathname, maybe logical) as a physical directory pathname,
or NIL when it is not an absolute existing directory other than the root."
  (ignore-errors
   (let* ((p (if (stringp candidate) (uiop:parse-native-namestring candidate) candidate))
          (p (if (typep p 'logical-pathname) (translate-logical-pathname p) p)))
     (when (uiop:absolute-pathname-p p)
       (let ((d (%physical-directory p)))
         (when (and (uiop:directory-exists-p d)
                    (string/= "/" (%ns d)))
           d))))))

(defun system-read-paths ()
  "Physical directories READ :SYSTEM keeps readable on this OS (executables, shared
libraries, system configuration, devices), plus the running Lisp's runtime and core
directories (and SBCL_HOME), so the image itself can be re-spawned confined."
  (let ((candidates
          (append (when (uiop:os-unix-p) '("/usr/" "/bin/" "/sbin/" "/etc/" "/dev/"))
                  (when (uiop:os-macosx-p)
                    '("/System/" "/Library/" "/private/etc/" "/private/var/db/" "/opt/homebrew/"))
                  (when (and (uiop:os-unix-p) (not (uiop:os-macosx-p)))
                    '("/lib/" "/lib64/" "/opt/"))
                  (when (uiop:os-windows-p)
                    (let ((root (uiop:getenv "SYSTEMROOT")))
                      (when (and root (plusp (length root)))
                        (list (uiop:ensure-directory-pathname
                               (uiop:parse-native-namestring root))))))
                  (%lisp-directories)))
        (seen '()))
    (dolist (candidate candidates (nreverse seen))
      (let ((p (%system-candidate candidate)))
        (when p
          (pushnew p seen :test #'string= :key #'%ns))))))

(defun %flip-case (string)
  (map 'string (lambda (c) (if (upper-case-p c) (char-downcase c) (char-upcase c))) string))

(defun %same-file-p (a b)
  "A and B (native namestrings) name the same existing file."
  #+(and sbcl (not win32))
  (handler-case
      (let ((sa (sb-posix:stat a)) (sb (sb-posix:stat b)))
        (and (= (sb-posix:stat-dev sa) (sb-posix:stat-dev sb))
             (= (sb-posix:stat-ino sa) (sb-posix:stat-ino sb))))
    (sb-posix:syscall-error () nil))
  #-(and sbcl (not win32))
  (let ((ta (probe-file (uiop:parse-native-namestring a)))
        (tb (probe-file (uiop:parse-native-namestring b))))
    (and ta tb (string-equal (%ns ta) (%ns tb)))))

(defun %case-insensitive-p (ns)
  "The volume holding the physical namestring NS ignores case. Windows: T. Unix: the
nearest existing ancestor whose last name has letters is looked up with that name's
case flipped; the same file means the volume folds case. No such ancestor: T on
macOS, else NIL."
  (if (uiop:os-windows-p)
      t
      (let ((dir (if (%dir-ns-p ns) ns (%parent-ns ns))))
        (loop
          (let ((name (car (last (uiop:split-string (string-right-trim "/" dir)
                                                    :separator "/")))))
            (cond ((or (string= dir "/") (null name) (string= name ""))
                   (return (uiop:os-macosx-p)))
                  ((and (%existing-physical dir) (string/= name (%flip-case name)))
                   (let ((flipped (concatenate 'string (%parent-ns dir) (%flip-case name))))
                     (return (%same-file-p (string-right-trim "/" dir) flipped))))
                  (t (setf dir (%parent-ns dir)))))))))

(defun %under-p (target entry &optional (fold (uiop:os-windows-p)))
  "TARGET and ENTRY physical native namestrings: TARGET is ENTRY or below it (a directory
entry ends in /, or \\ on Windows), or equals a file entry. FOLD: compare ignoring case
\(Windows, or a case-insensitive volume)."
  (let ((same (if fold #'string-equal #'string=)))
    (if (%dir-ns-p entry)
        (let ((n (1- (length entry))))
          (or (and (>= (length target) (length entry))
                   (funcall same entry target :end2 (length entry)))
              (and (= (length target) n)
                   (funcall same target entry :end2 n))))
        (funcall same target entry))))

(defun %physical-ns (path)
  (%ns (physical-path path)))

(defun %device-namestrings ()
  (unless (uiop:os-windows-p)
    (mapcar (lambda (d) (or (ignore-errors (%physical-ns d)) d)) +device-paths+)))

(defun %write-namestrings (confinement tmp)
  "Where CONFINEMENT lets a launch with private temp directory TMP write."
  (append (mapcar (lambda (w) (%ns (%physical-directory w))) (confinement-writable confinement))
          (when tmp (list (%ns (%physical-directory tmp))))
          (when (eq (confinement-tmp confinement) :shared)
            (list (%ns (%physical-directory (uiop:temporary-directory)))))
          (%device-namestrings)))

(defun %decide-connect (network host port)
  (cond ((eq network :none) :deny)
        ((eq network :allow) :allow)
        ((some (lambda (rule)
                 (and (eql port (egress-rule-port rule))
                      (or (string= "*" (egress-rule-host rule))
                          (string-equal host (egress-rule-host rule)))))
               (sandbox-network-policy-egress network))
         :allow)
        (t :deny)))

(defun confinement-decide (confinement operation target &key tmp)
  "The reference decision: :ALLOW or :DENY. OPERATION :READ or :WRITE with TARGET a
path (resolved with PHYSICAL-PATH, so symlinks, dangling ones too, and .. cannot
escape; compared ignoring case on a case-insensitive volume), or :CONNECT with
TARGET (host . port). TMP: the launch's private temp directory (writable). Rules:
under DENY-READ → :DENY for read and write; :WRITE → allowed under WRITABLE, TMP, the
system temp directory when TMP is :SHARED, or on +DEVICE-PATHS+; :READ → READ :ALL
allows, READ :SYSTEM allows under WRITABLE, READABLE (the path or below),
SYSTEM-READ-PATHS, TMP and +DEVICE-PATHS+; :CONNECT → :NONE denies, :ALLOW allows, a
policy allows when a rule's port is PORT and its host is \"*\" or HOST (case-insensitive).
\"Under\" means equal to or below a directory entry, or equal to a file entry."
  (ecase operation
    (:connect
     (%decide-connect (confinement-network confinement) (car target) (cdr target)))
    ((:read :write)
     (let* ((ns (%physical-ns target))
            ;; The existing prefix is in its on-disk case; a missing tail keeps the
            ;; spelling given, so a case-insensitive volume compares ignoring case (#3).
            (fold (%case-insensitive-p ns)))
       (flet ((under-any (entries) (some (lambda (entry) (%under-p ns entry fold)) entries)))
         (cond ((under-any (mapcar #'%physical-ns (confinement-deny-read confinement))) :deny)
               ((and (not (uiop:os-windows-p)) (%terminal-device-ns-p ns))
                ;; Terminals are the user's: only the launcher's own one (and /dev/tty, then
                ;; that one) is open (compute-backend-seatbelt#4).
                (let ((terminal (confinement-terminal confinement)))
                  (if (and terminal (or (string= ns terminal) (string= ns "/dev/tty")))
                      :allow
                      :deny)))
               ((under-any (%write-namestrings confinement tmp)) :allow)
               ((eq operation :write) :deny)
               ((eq (confinement-read confinement) :all) :allow)
               ((under-any (mapcar #'%physical-ns (confinement-readable confinement))) :allow)
               ((under-any (mapcar #'%ns (system-read-paths))) :allow)
               (t :deny)))))))

;;; The environment

(defun %split-env-entry (entry)
  (let ((i (position #\= entry :start (min 1 (length entry)))))
    (if i
        (cons (subseq entry 0 i) (subseq entry (1+ i)))
        (cons entry ""))))

(defun image-environment ()
  "This image's environment as an alist ((name . value) …): the full environ on SBCL;
elsewhere the +DEFAULT-ENV-ALLOW+ names that are set (prefix entries match nothing)."
  #+sbcl (mapcar #'%split-env-entry (sb-ext:posix-environ))
  #-sbcl (loop for name in +default-env-allow+
               for value = (and (not (find #\* name)) (uiop:getenv name))
               when value collect (cons name value)))

(defun %env-test ()
  (if (uiop:os-windows-p) #'string-equal #'string=))

(defun %env-allowed-p (name allow test)
  (some (lambda (pattern)
          (let ((n (length pattern)))
            (if (and (plusp n) (char= #\* (char pattern (1- n))))
                (and (>= (length name) (1- n))
                     (funcall test pattern name :end1 (1- n) :end2 (1- n)))
                (funcall test pattern name))))
        allow))

(defun %env-put (env entry test)
  "ENV with ENTRY (name . value) applied: replaced by name, a NIL value removes."
  (let ((rest (remove (car entry) env :key #'car :test test)))
    (if (cdr entry)
        (cons (cons (car entry) (cdr entry)) rest)
        rest)))

(defun %env-sorted (env)
  (stable-sort (copy-list env) #'string< :key #'car))

(defun confinement-environment (confinement &key (base (image-environment)) extra tmp)
  "The child's complete environment (an alist sorted by name, STRING<). :INHERIT starts
from BASE; :SCRUB keeps the BASE entries ENV-ALLOW names (case-insensitive on
Windows). Then CONFINEMENT-ENV, then
EXTRA (both alists, NIL value unsets), then TMPDIR = TMP's native namestring when TMP."
  (let ((test (%env-test))
        (inherit (eq (confinement-env-mode confinement) :inherit))
        (allow (confinement-env-allow confinement))
        (env '()))
    (dolist (entry base)
      (when (or inherit (%env-allowed-p (car entry) allow test))
        (setf env (%env-put env entry test))))
    (dolist (entry (confinement-env confinement))
      (setf env (%env-put env entry test)))
    (dolist (entry extra)
      (setf env (%env-put env entry test)))
    (when tmp
      (setf env (%env-put env (cons "TMPDIR" (%ns tmp)) test)))
    (%env-sorted env)))

(defun confinement-summary (confinement)
  "A printable plist for unit files and logs: (:writable (\"/…/\" …) :readable (…)
:read :all :deny-read (…) :network :none|:allow|:policy :env-mode :scrub :tmp :private
:limits (:cpu-limit n …)) — native namestrings, limits only when set (WALL-CLOCK too)."
  (let ((c confinement)
        (network (confinement-network confinement)))
    (list :writable (mapcar #'%ns (confinement-writable c))
          :readable (mapcar #'%ns (confinement-readable c))
          :read (confinement-read c)
          :deny-read (mapcar #'%ns (confinement-deny-read c))
          :network (if (keywordp network) network :policy)
          :env-mode (confinement-env-mode c)
          :tmp (confinement-tmp c)
          :terminal
          (confinement-terminal c)
          :limits (loop for (key reader) in '((:cpu-limit confinement-cpu-limit)
                                              (:memory-limit confinement-memory-limit)
                                              (:file-size-limit confinement-file-size-limit)
                                              (:process-limit confinement-process-limit)
                                              (:wall-clock confinement-wall-clock))
                        for value = (funcall reader c)
                        when value append (list key value)))))

;;; Launches

(defclass confined-launch ()
  ((backend :initarg :backend :reader confined-launch-backend)
   (confinement :initarg :confinement :reader confined-launch-confinement
                :documentation "The resolved confinement that was checked.")
   (argv :initarg :argv :reader confined-launch-argv)
   (env :initarg :env :reader confined-launch-env
        :documentation "The complete environment (alist): launch with :ENV-MODE :REPLACE.")
   (directory :initarg :directory :reader confined-launch-directory)
   (tmp :initarg :tmp :reader confined-launch-tmp :initform nil
        :documentation "The private temp directory (physical), or NIL.")
   (cleanups :initarg :cleanups :initform nil :accessor %launch-cleanups)
   (released :initform nil :accessor %launch-released))
  (:documentation "What to exec: ARGV with exactly ENV in DIRECTORY. Release it after the
process (and its tree) ended: RELEASE-CONFINED-LAUNCH."))

(defun confined-launch-p (object)
  (typep object 'confined-launch))

(defun confined-launch-released-p (launch)
  (and (%launch-released launch) t))

(defun %start-directory (resolved directory)
  "The launch's physical start directory, or :TMP for the private temp directory (not
created yet). Refuses with INVALID-CONFINEMENT :DIRECTORY; creates nothing."
  (flet ((readable (d given)
           (unless (uiop:directory-exists-p d)
             (%invalid :directory given "not an existing directory"))
           (when (eq :deny (confinement-decide resolved :read d))
             (%invalid :directory given "not readable under the confinement"))
           (uiop:ensure-directory-pathname d)))
    (cond (directory
           (readable (physical-path (%absolute-pathname :directory directory :directory t))
                     directory))
          ((confinement-writable resolved)
           (readable (first (confinement-writable resolved)) nil))
          ((eq (confinement-tmp resolved) :private) :tmp)
          (t (readable (%physical-directory (uiop:getcwd)) nil)))))

(defun %private-tmp-p (pathname)
  (let ((name (car (last (pathname-directory pathname)))))
    (and (stringp name) (uiop:string-prefix-p "stack-compute-" name))))

(defun make-private-tmp ()
  "A fresh stack-compute-<16 lowercase hex>/ (mode 0700 on SBCL) under the physical
system temp directory → its physical directory pathname. Pair it with
DELETE-PRIVATE-TMP. Confining backends use these for a launch's private TMPDIR."
  (let ((base (%physical-directory (uiop:temporary-directory)))
        (state (make-random-state t)))
    (loop
      (let ((dir (merge-pathnames
                  (format nil "stack-compute-~(~16,'0x~)/" (random (expt 16 16) state))
                  base)))
        (unless (uiop:directory-exists-p dir)
          (multiple-value-bind (path created)
              #+sbcl (ensure-directories-exist dir :mode #o700)
              #-sbcl (ensure-directories-exist dir)
            (declare (ignore path))
            (when created
              (return (uiop:ensure-directory-pathname (truename dir))))))))))

(defun delete-private-tmp (tmp)
  "Delete TMP, a directory MAKE-PRIVATE-TMP made, and everything in it; symlinks in it
are removed, never followed. → T when it existed, NIL when TMP is NIL or gone. A
directory whose name lacks the stack-compute- prefix → ERROR, nothing deleted."
  (when tmp
    (let ((dir (uiop:ensure-directory-pathname tmp)))
      (unless (%private-tmp-p dir)
        (error 'compute-error
               :message (format nil "not a private temp directory (stack-compute-…): ~a"
                                (%ns dir))))
      (when (uiop:directory-exists-p dir)
        (uiop:delete-directory-tree dir :validate #'%private-tmp-p :if-does-not-exist :ignore)
        t))))

(defun confine-command (backend confinement argv &key directory env terminal)
  "CHECK-CONFINEMENT, RESOLVE-CONFINEMENT, make the private temp directory (TMP
:PRIVATE: stack-compute-<16 lowercase hex>/ under the system temp directory,
physical), pick DIRECTORY (default: the
first WRITABLE, else the temp directory, else the current directory; it must be
readable under the confinement, else INVALID-CONFINEMENT :DIRECTORY), build the
environment (CONFINEMENT-ENVIRONMENT with ENV as EXTRA and the temp directory), call
BACKEND-CONFINE-ARGV and add its extra env. TERMINAL: the terminal device the
launcher made for this command, in place of CONFINEMENT's (same rules as that slot).
→ a CONFINED-LAUNCH. A refusal happens before anything is created on disk."
  (let* ((resolved (resolve-confinement (check-confinement backend (if terminal
                                                                       (%copy-confinement confinement :terminal terminal)
                                                                       confinement))))
         (start (%start-directory resolved directory))
         ;; Every refusal is above this line: from here on things exist on disk.
         (tmp (when (eq (confinement-tmp resolved) :private) (make-private-tmp)))
         (cleanups '())
         (launch nil))
    (unwind-protect
         (let* ((dir (if (eq start :tmp) tmp start))
                (base-env (confinement-environment resolved :extra env :tmp tmp)))
           (multiple-value-bind (argv2 extra-env backend-cleanups)
               (backend-confine-argv backend resolved (copy-list argv) dir tmp)
             (setf cleanups backend-cleanups)
             (let ((test (%env-test))
                   (full base-env))
               (dolist (entry extra-env)
                 (setf full (%env-put full entry test)))
               (setf launch (make-instance 'confined-launch
                                           :backend backend :confinement resolved
                                           :argv argv2 :env (%env-sorted full)
                                           :directory dir :tmp tmp
                                           :cleanups backend-cleanups)))))
      (unless launch
        ;; A late failure: undo what exists, then let the error propagate.
        (dolist (f cleanups)
          (ignore-errors (funcall f)))
        (ignore-errors (delete-private-tmp tmp))))
    launch))

(defun release-confined-launch (launch)
  "Run the backend's cleanups and delete the private temp directory tree. → T the first
time, NIL after (idempotent). A failing cleanup does not stop the others."
  (unless (%launch-released launch)
    (setf (%launch-released launch) t)
    (dolist (f (%launch-cleanups launch))
      (ignore-errors (funcall f)))
    (delete-private-tmp (confined-launch-tmp launch))
    t))

(defmacro with-confined-launch ((var backend confinement argv &rest keys) &body body)
  "Bind VAR to (CONFINE-COMMAND BACKEND CONFINEMENT ARGV . KEYS); release it however BODY exits."
  `(let ((,var (confine-command ,backend ,confinement ,argv ,@keys)))
     (unwind-protect (progn ,@body)
       (release-confined-launch ,var))))

(defun %process-group-p ()
  "T when the process backend can start a process group (and so kill the whole tree)."
  (let ((backend process-protocol:*process-backend*))
    (and backend (process-protocol:backend-supports-p backend :process-group) t)))

(defun run-confined (backend confinement argv &key directory env input wall-clock
                                                (output-limit *default-output-limit*))
  "Run ARGV confined, to the end, through PROCESS-PROTOCOL:RUN (:ENV-MODE :REPLACE,
:PROCESS-GROUP T where the process backend supports it, output and error output as
strings, INPUT a string, an octet vector or NIL) → SANDBOX-RESULT. WALL-CLOCK
\(default the confinement's, else *DEFAULT-WALL-CLOCK*) exceeded → the process tree is
killed and SANDBOX-TIMEOUT is signalled (restart ABORT-EXECUTION → NIL).
OUTPUT-LIMIT (default *DEFAULT-OUTPUT-LIMIT*, NIL for none): bytes kept per stream;
a stream past it is cut (the child gets SIGPIPE) and SANDBOX-RESULT-TRUNCATED names
it. The launch is always released."
  (let ((limit (or wall-clock (confinement-wall-clock confinement) *default-wall-clock*)))
    (with-confined-launch (launch backend confinement argv :directory directory :env env)
      (multiple-value-bind (code out err truncated)
          (handler-case
              (process-protocol:run (confined-launch-argv launch)
                                    :env (confined-launch-env launch)
                                    :env-mode :replace
                                    :directory (confined-launch-directory launch)
                                    :process-group (%process-group-p)
                                    :input input
                                    :output :string
                                    :error-output :string
                                    :output-limit output-limit
                                    :timeout limit)
            ;; Unwinding out of RUN killed the process (tree).
            (process-protocol:process-timeout-error () :timeout))
        (if (eq code :timeout)
            (restart-case (error 'sandbox-timeout
                                 :limit limit
                                 :message "wall-clock limit exceeded; the process tree was killed")
              (abort-execution ()
                :report "Abort the confined command (RUN-CONFINED returns NIL)."
                nil))
            (make-sandbox-result :exit-code code :stdout out :stderr err
                                 :truncated truncated))))))

(defun %check-spec-carried (spec confinement)
  "INVALID-CONFINEMENT for the first SPEC field CONFINEMENT does not carry (see
RUN-SANDBOXED on a CONFINING-BACKEND)."
  (flet ((refuse (field value why)
           (error 'invalid-confinement
                  :spec spec :field field :value value
                  :message (format nil "the spec's ~(~s~) is not carried by the confinement: ~a"
                                   field why))))
    (loop for (field spec-value conf-value) in
          (list (list :cpu-limit (sandbox-spec-cpu-limit spec) (confinement-cpu-limit confinement))
                (list :memory-limit (sandbox-spec-memory-limit spec)
                      (confinement-memory-limit confinement)))
          do (when (and spec-value
                        (not (and (realp spec-value) conf-value (<= conf-value spec-value))))
               (refuse field spec-value
                       "set the limit on the confinement (a confining backend enforces only that)")))
    (when (sandbox-spec-mounts spec)
      (refuse :mounts (sandbox-spec-mounts spec)
              "a confinement has no mounts; use :writable / :readable"))
    (let ((network (sandbox-spec-network spec)))
      (unless (or (eq network :none) (eq network (confinement-network confinement)))
        (refuse :network network "set the network on the confinement")))))

(defmethod run-sandboxed ((backend confining-backend) spec)
  "The spec's :COMMAND under its :CONFINEMENT (RUN-CONFINED with the spec's :ENV as
extra env, :DIRECTORY, :INPUT, :WALL-CLOCK and :OUTPUT-LIMIT). No confinement →
INVALID-CONFINEMENT :CONFINEMENT; :CODE → SANDBOX-DENIED. A spec field the
confinement does not carry → INVALID-CONFINEMENT naming it, before anything runs
\(compute-protocol#16): :CPU-LIMIT / :MEMORY-LIMIT unless the confinement's limit is
set and no larger; any :MOUNTS; a :NETWORK other than :NONE unless the confinement's
network is the same."
  (let* ((spec (coerce-sandbox-spec spec))
         (confinement (sandbox-spec-confinement spec)))
    (when (sandbox-spec-code spec)
      (error 'sandbox-denied :spec spec :policy :lisp
                             :message "a confining backend runs :command only"))
    (unless confinement
      (error 'invalid-confinement :spec spec :field :confinement :value nil
                                  :message "a confining backend needs a :confinement"))
    (unless (sandbox-spec-command spec)
      (error 'compute-error :spec spec :message "sandbox-spec needs :command"))
    (%check-spec-carried spec confinement)
    (run-confined backend confinement (%string-list (sandbox-spec-command spec))
                  :env (mapcar (lambda (entry)
                                 (cons (%env-name (car entry))
                                       (and (cdr entry) (princ-to-string (cdr entry)))))
                               (sandbox-spec-env spec))
                  :directory (%host-directory (sandbox-spec-directory spec))
                  :input (sandbox-spec-input spec)
                  :wall-clock (sandbox-spec-wall-clock spec)
                  :output-limit (or (sandbox-spec-output-limit spec) *default-output-limit*))))
