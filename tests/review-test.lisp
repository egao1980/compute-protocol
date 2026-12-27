(in-package #:compute-protocol/tests)

;;; 2026-12-17 review: compute-protocol#15 (output cap, default wall clock),
;;; #16 (run-sandboxed on a confining backend), compute-backend-seatbelt#4
;;; (terminals).

;;; #15

(deftest run-confined-output-limit
  (if (not (unix-p))
      (skip "/bin/sh")
      (with-temp-tree (root "area/" "ro/")
        (let ((r (compute-protocol:run-confined
                  (compute-protocol:make-model-confinement-backend)
                  (%area-confinement root)
                  (sh "head -c 10000000 /dev/zero")
                  :output-limit (* 1024 1024))))
          (ok (= (* 1024 1024) (length (compute-protocol:sandbox-result-stdout r)))
              "10 MB written, 1 MiB kept")
          (ok (equal '(:output) (compute-protocol:sandbox-result-truncated r))
              "the result says the output was cut")))))

(deftest run-confined-default-output-limit
  (if (not (unix-p))
      (skip "/bin/sh")
      (with-temp-tree (root "area/" "ro/")
        (ok (typep compute-protocol:*default-output-limit* '(integer 1)))
        (let* ((compute-protocol:*default-output-limit* 1000)
               (r (compute-protocol:run-confined
                   (compute-protocol:make-model-confinement-backend)
                   (%area-confinement root) '("/usr/bin/yes"))))
          (ok (= 1000 (length (compute-protocol:sandbox-result-stdout r)))
              "an endless writer stops at the default cap")
          (ok (equal '(:output) (compute-protocol:sandbox-result-truncated r)))))))

(deftest run-confined-default-wall-clock
  (if (not (unix-p))
      (skip "/bin/sh")
      (with-temp-tree (root "area/" "ro/")
        (ok (typep compute-protocol:*default-wall-clock* '(real (0))))
        (let* ((compute-protocol:*default-wall-clock* 1)
               (signalled nil)
               (r (handler-bind ((compute-protocol:sandbox-timeout
                                   (lambda (c)
                                     (setf signalled (compute-protocol:sandbox-timeout-limit c))
                                     (invoke-restart 'compute-protocol:abort-execution))))
                    (compute-protocol:run-confined (compute-protocol:make-model-confinement-backend)
                                                   (%area-confinement root) (sh "sleep 5")))))
          (ok (null r))
          (ok (eql 1 signalled) "no wall clock on the call or the confinement: the default applies")))))

(deftest result-not-truncated
  (ng (compute-protocol:sandbox-result-truncated (compute-protocol:make-sandbox-result :exit-code 0)))
  (ok (equal '(:error-output)
             (compute-protocol:sandbox-result-truncated
              (compute-protocol:make-sandbox-result :exit-code 0 :truncated '(:error-output))))))

(deftest native-output-limit
  (if (not (unix-p))
      (skip "/bin/sh")
      (let ((r (compute-protocol:run-sandboxed
                (compute-protocol:make-native-process-backend)
                (compute-protocol:make-sandbox-spec :command (sh "head -c 100000 /dev/zero")
                                                    :output-limit 1000))))
        (ok (= 1000 (length (compute-protocol:sandbox-result-stdout r))))
        (ok (equal '(:output) (compute-protocol:sandbox-result-truncated r)))
        (ok (eql 1000 (compute-protocol:sandbox-spec-output-limit
                       (compute-protocol:make-sandbox-spec :command '("true") :output-limit 1000)))))))

;;; #16

(deftest run-sandboxed-confining-directory-and-input
  (if (not (unix-p))
      (skip "/bin/sh")
      (with-temp-tree (root "area/" "area/sub/" "ro/")
        (let ((backend (compute-protocol:make-model-confinement-backend))
              (c (%area-confinement root)))
          (ok (equal (string-right-trim "/" (%ns (sub root "area/sub/")))
                     (string-right-trim '(#\Newline)
                                        (compute-protocol:sandbox-result-stdout
                                         (compute-protocol:run-sandboxed
                                          backend (compute-protocol:make-sandbox-spec
                                                   :command (sh "pwd -P") :confinement c
                                                   :directory (%ns (sub root "area/sub/")))))))
              "the spec's :directory is the start directory")
          (ok (equal "from-stdin"
                     (compute-protocol:sandbox-result-stdout
                      (compute-protocol:run-sandboxed
                       backend (compute-protocol:make-sandbox-spec
                                :command '("/bin/cat") :confinement c :input "from-stdin"))))
              "the spec's :input reaches stdin")))))

(deftest-parametrize run-sandboxed-confining-refuses-uncarried
    ((field spec-args)
     (:memory-limit '(:memory-limit 1000))
     (:cpu-limit '(:cpu-limit 1))
     (:mounts '(:mounts ("/tmp")))
     (:network '(:network :allow)))
  (with-temp-tree (root "area/" "ro/")
    (let ((e (handler-case
                 (progn (compute-protocol:run-sandboxed
                         (compute-protocol:make-model-confinement-backend)
                         (apply #'compute-protocol:make-sandbox-spec
                                :command '("true") :confinement (%area-confinement root)
                                spec-args))
                        nil)
               (compute-protocol:invalid-confinement (e) e))))
      (ok e "refused before anything runs")
      (ok (and e (eq field (compute-protocol:invalid-confinement-field e)))))))

(deftest run-sandboxed-confining-carried-limits-run
  (if (not (unix-p))
      (skip "/bin/sh")
      (with-temp-tree (root "area/" "ro/")
        (let ((r (compute-protocol:run-sandboxed
                  (compute-protocol:make-model-confinement-backend)
                  (compute-protocol:make-sandbox-spec
                   :command '("true") :cpu-limit 10 :network :none
                   :confinement (%area-confinement root :cpu-limit 5)))))
          (ok (eql 0 (compute-protocol:sandbox-result-exit-code r))
              "a spec limit the confinement meets (or beats) is fine")))))

;;; compute-backend-seatbelt#4: no terminal unless the launcher hands one in.

(deftest device-paths-have-no-terminal
  (ng (member "/dev/tty" compute-protocol:+device-paths+ :test #'string=)))

(deftest-parametrize terminal-devices-denied
    ((read path)
     (:all "/dev/tty")
     (:all "/dev/ttys003")
     (:all "/dev/pts/3")
     (:system "/dev/tty")
     (:system "/dev/ttys003"))
  (if (not (unix-p))
      (skip "Unix devices")
      (with-temp-tree (root "area/" "ro/")
        (let ((c (%area-confinement root :read read)))
          (ok (eq :deny (compute-protocol:confinement-decide c :read path)))
          (ok (eq :deny (compute-protocol:confinement-decide c :write path)))))))

(deftest terminal-slot
  (with-temp-tree (root "area/" "ro/")
    (let ((c (%area-confinement root :terminal "/dev/ttys042")))
      (ok (equal "/dev/ttys042" (compute-protocol:confinement-terminal c)))
      (ok (member :terminal (compute-protocol:confinement-requirements c)))
      (ng (member :terminal (compute-protocol:confinement-requirements (%area-confinement root))))
      (ok (member :terminal compute-protocol:+confinement-features+))
      (when (unix-p)
        (ok (eq :allow (compute-protocol:confinement-decide c :write "/dev/ttys042")))
        (ok (eq :allow (compute-protocol:confinement-decide c :read "/dev/tty"))
            "its own controlling terminal")
        (ok (eq :deny (compute-protocol:confinement-decide c :read "/dev/ttys043"))
            "another terminal stays closed"))
      (ok (equal "/dev/ttys042"
                 (compute-protocol:confinement-terminal (compute-protocol:resolve-confinement c)))
          "resolving keeps it")
      (ok (signals (compute-protocol:check-confinement
                    (compute-protocol:make-model-confinement-backend
                     :features (remove :terminal compute-protocol:+confinement-features+))
                    c)
                   'compute-protocol:confinement-unsupported)
          "a backend that cannot allow one terminal refuses"))))

(deftest-parametrize terminal-slot-checked
    ((value)
     ("relative/tty")
     ("/etc/passwd")
     ("/dev/ttys1\") (allow default")
     (42))
  (ok (signals (compute-protocol:make-confinement :terminal value)
               'compute-protocol:invalid-confinement)))

;;; agent-tools#26: the launcher learns the terminal's name after the confinement was made
(deftest confine-command-terminal
  (with-temp-tree (root "area/")
    (let* ((backend (compute-protocol:make-model-confinement-backend))
           (c (%area-confinement root :env '(("A" . "b")) :wall-clock 7)))
      (flet ((launched (confinement &rest keys)
               (let ((launch (apply #'compute-protocol:confine-command backend confinement '("true") keys)))
                 (compute-protocol:release-confined-launch launch)
                 (compute-protocol:confined-launch-confinement launch))))
        (let ((with (launched c :terminal "/dev/ttys042"))
              (without (launched c)))
          (ok (equal "/dev/ttys042" (compute-protocol:confinement-terminal with)))
          (ok (null (compute-protocol:confinement-terminal without)))
          (ok (null (compute-protocol:confinement-terminal c)) "the caller's value is unchanged")
          (flet ((rest-of (confinement)
                   (let ((summary (copy-list (compute-protocol:confinement-summary confinement))))
                     (remf summary :terminal)
                     summary)))
            (ok (equal (rest-of with) (rest-of without)) "nothing else changes")))
        (ok (equal "/dev/ttys043"
                   (compute-protocol:confinement-terminal
                    (launched (%area-confinement root :terminal "/dev/ttys042")
                              :terminal "/dev/ttys043")))))
      (ok (signals (compute-protocol:confine-command backend c '("true") :terminal "/dev/disk0")
                   'compute-protocol:invalid-confinement)
          "only a terminal device")
      (ok (signals (compute-protocol:confine-command
                    (compute-protocol:make-model-confinement-backend
                     :features (remove :terminal compute-protocol:+confinement-features+))
                    c '("true") :terminal "/dev/ttys042")
                   'compute-protocol:confinement-unsupported)
          "a backend that cannot allow one terminal refuses"))))
