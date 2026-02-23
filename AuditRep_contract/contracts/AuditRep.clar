;; AuditRep - Security Auditor Credibility Contract
;; Tracks auditor reputation via completion rates, finding accuracy, and multi-sig verification
;; Version: 1.0.0

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED         (err u100))
(define-constant ERR-AUDITOR-NOT-FOUND      (err u101))
(define-constant ERR-AUDITOR-EXISTS         (err u102))
(define-constant ERR-AUDIT-NOT-FOUND        (err u103))
(define-constant ERR-AUDIT-EXISTS           (err u104))
(define-constant ERR-INVALID-SCORE          (err u105))
(define-constant ERR-INVALID-STATUS         (err u106))
(define-constant ERR-ALREADY-VERIFIED       (err u107))
(define-constant ERR-NOT-VERIFIER           (err u108))
(define-constant ERR-INSUFFICIENT-SIGS      (err u109))
(define-constant ERR-AUDIT-NOT-PENDING      (err u110))
(define-constant ERR-SELF-VERIFY            (err u111))
(define-constant ERR-ALREADY-SIGNED         (err u112))
(define-constant ERR-INVALID-PARAM          (err u113))
(define-constant ERR-FINDING-NOT-FOUND      (err u114))
(define-constant ERR-AUDIT-CLOSED           (err u115))
(define-constant ERR-VERIFIER-EXISTS        (err u116))
(define-constant ERR-VERIFIER-NOT-FOUND     (err u117))
(define-constant ERR-MAX-VERIFIERS          (err u118))
(define-constant ERR-NOT-AUDITOR            (err u119))

;; Audit status codes
(define-constant STATUS-PENDING     u0)
(define-constant STATUS-IN-PROGRESS u1)
(define-constant STATUS-COMPLETED   u2)
(define-constant STATUS-VERIFIED    u3)
(define-constant STATUS-DISPUTED    u4)
(define-constant STATUS-CANCELLED   u5)

;; Finding severity codes
(define-constant SEVERITY-INFO     u0)
(define-constant SEVERITY-LOW      u1)
(define-constant SEVERITY-MEDIUM   u2)
(define-constant SEVERITY-HIGH     u3)
(define-constant SEVERITY-CRITICAL u4)

;; Finding validation outcome codes
(define-constant OUTCOME-PENDING    u0)
(define-constant OUTCOME-CONFIRMED  u1)
(define-constant OUTCOME-DISPUTED   u2)
(define-constant OUTCOME-REJECTED   u3)

;; Score constants (basis points, out of 10000)
(define-constant MAX-SCORE               u10000)
(define-constant MIN-VERIFIERS-REQUIRED  u2)
(define-constant MAX-VERIFIERS-PER-AUDIT u5)

;; Weight constants for reputation calculation (sum = 100)
(define-constant WEIGHT-COMPLETION  u30)
(define-constant WEIGHT-ACCURACY    u40)
(define-constant WEIGHT-TIMELINESS  u20)
(define-constant WEIGHT-EXPERIENCE  u10)

;; ============================================================
;; DATA MAPS & VARS
;; ============================================================

;; Global counters
(define-data-var next-audit-id    uint u1)
(define-data-var next-finding-id  uint u1)
(define-data-var total-auditors   uint u0)
(define-data-var total-audits     uint u0)

;; Authorized verifiers (trusted parties that can validate audit quality)
(define-map authorized-verifiers
  { verifier: principal }
  {
    active:           bool,
    added-at:         uint,
    audits-verified:  uint,
    added-by:         principal
  }
)

;; Core auditor profile
(define-map auditors
  { auditor: principal }
  {
    registered-at:        uint,
    display-name:         (string-ascii 64),
    active:               bool,
    ;; Completion metrics
    audits-accepted:      uint,
    audits-completed:     uint,
    audits-cancelled:     uint,
    ;; Finding accuracy metrics
    total-findings:       uint,
    confirmed-findings:   uint,
    disputed-findings:    uint,
    rejected-findings:    uint,
    ;; Severity-weighted findings
    critical-confirmed:   uint,
    high-confirmed:       uint,
    medium-confirmed:     uint,
    low-confirmed:        uint,
    ;; Timeliness metrics
    on-time-completions:  uint,
    late-completions:     uint,
    ;; Reputation score (0-10000 basis points)
    reputation-score:     uint,
    last-score-update:    uint
  }
)

;; Audit engagements
(define-map audits
  { audit-id: uint }
  {
    auditor:       principal,
    client:        principal,
    title:         (string-ascii 128),
    status:        uint,
    created-at:    uint,
    started-at:    uint,
    due-at:        uint,
    completed-at:  uint,
    verified-at:   uint,
    finding-count: uint,
    ;; Multi-sig verification tracking
    required-sigs: uint,
    sig-count:     uint,
    ;; Scope hash (off-chain document commitment)
    scope-hash:    (buff 32)
  }
)

;; Multi-sig audit verifications
(define-map audit-signatures
  { audit-id: uint, verifier: principal }
  {
    signed-at:     uint,
    quality-score: uint,
    notes-hash:    (buff 32)
  }
)

;; Individual findings within an audit
(define-map findings
  { finding-id: uint }
  {
    audit-id:    uint,
    auditor:     principal,
    severity:    uint,
    title:       (string-ascii 128),
    outcome:     uint,
    reported-at: uint,
    resolved-at: uint,
    detail-hash: (buff 32),
    resolved-by: (optional principal)
  }
)

;; Index: audit -> finding IDs by position
(define-map audit-finding-index
  { audit-id: uint, index: uint }
  { finding-id: uint }
)

;; Index: audit -> verifier principals by position
(define-map audit-verifier-index
  { audit-id: uint, index: uint }
  { verifier: principal }
)

(define-map audit-verifier-count
  { audit-id: uint }
  { count: uint }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-authorized-verifier (who principal))
  (match (map-get? authorized-verifiers { verifier: who })
    entry (get active entry)
    false
  )
)

(define-private (auditor-exists (who principal))
  (is-some (map-get? auditors { auditor: who }))
)

(define-private (audit-exists (audit-id uint))
  (is-some (map-get? audits { audit-id: audit-id }))
)

;; Safe integer division returning 0 on divide-by-zero
(define-private (safe-div (a uint) (b uint))
  (if (is-eq b u0) u0 (/ a b))
)

;; Clamp a value between 0 and MAX-SCORE
(define-private (clamp-score (val uint))
  (if (> val MAX-SCORE) MAX-SCORE val)
)

;; Calculate completion rate in basis points (0-10000)
(define-private (calc-completion-rate (completed uint) (accepted uint))
  (if (is-eq accepted u0)
    u0
    (clamp-score (/ (* completed MAX-SCORE) accepted))
  )
)

;; Calculate finding accuracy rate in basis points (0-10000)
(define-private (calc-accuracy-rate (confirmed uint) (total uint))
  (if (is-eq total u0)
    u0
    (clamp-score (/ (* confirmed MAX-SCORE) total))
  )
)

;; Calculate timeliness rate in basis points (0-10000)
(define-private (calc-timeliness-rate (on-time uint) (total uint))
  (if (is-eq total u0)
    u0
    (clamp-score (/ (* on-time MAX-SCORE) total))
  )
)

;; Experience bonus via step function (0-10000)
(define-private (calc-experience-bonus (completed uint))
  (if (>= completed u50)
    MAX-SCORE
    (if (>= completed u20)
      u8000
      (if (>= completed u10)
        u6000
        (if (>= completed u5)
          u4000
          (if (>= completed u1)
            u2000
            u0
          )
        )
      )
    )
  )
)

;; Weighted reputation score computation
(define-private (compute-reputation
    (completion-rate  uint)
    (accuracy-rate    uint)
    (timeliness-rate  uint)
    (experience-bonus uint))
  (let (
    (w-completion  (/ (* completion-rate  WEIGHT-COMPLETION)  u100))
    (w-accuracy    (/ (* accuracy-rate    WEIGHT-ACCURACY)    u100))
    (w-timeliness  (/ (* timeliness-rate  WEIGHT-TIMELINESS)  u100))
    (w-experience  (/ (* experience-bonus WEIGHT-EXPERIENCE)  u100))
  )
    (clamp-score (+ w-completion (+ w-accuracy (+ w-timeliness w-experience))))
  )
)

;; ============================================================
;; ADMIN FUNCTIONS
;; ============================================================

;; Add a trusted verifier
(define-public (add-verifier (verifier principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? authorized-verifiers { verifier: verifier })) ERR-VERIFIER-EXISTS)
    (map-set authorized-verifiers
      { verifier: verifier }
      {
        active:          true,
        added-at:        stacks-block-height,
        audits-verified: u0,
        added-by:        tx-sender
      }
    )
    (ok true)
  )
)

;; Deactivate a verifier
(define-public (remove-verifier (verifier principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? authorized-verifiers { verifier: verifier })
      entry
        (begin
          (map-set authorized-verifiers
            { verifier: verifier }
            (merge entry { active: false })
          )
          (ok true)
        )
      ERR-VERIFIER-NOT-FOUND
    )
  )
)

;; ============================================================
;; AUDITOR REGISTRATION
;; ============================================================

(define-public (register-auditor (display-name (string-ascii 64)))
  (begin
    (asserts! (> (len display-name) u0)        ERR-INVALID-PARAM)
    (asserts! (not (auditor-exists tx-sender)) ERR-AUDITOR-EXISTS)
    (map-set auditors
      { auditor: tx-sender }
      {
        registered-at:       stacks-block-height,
        display-name:        display-name,
        active:              true,
        audits-accepted:     u0,
        audits-completed:    u0,
        audits-cancelled:    u0,
        total-findings:      u0,
        confirmed-findings:  u0,
        disputed-findings:   u0,
        rejected-findings:   u0,
        critical-confirmed:  u0,
        high-confirmed:      u0,
        medium-confirmed:    u0,
        low-confirmed:       u0,
        on-time-completions: u0,
        late-completions:    u0,
        reputation-score:    u0,
        last-score-update:   stacks-block-height
      }
    )
    (var-set total-auditors (+ (var-get total-auditors) u1))
    (ok true)
  )
)

;; Update display name
(define-public (update-display-name (new-name (string-ascii 64)))
  (begin
    (asserts! (> (len new-name) u0) ERR-INVALID-PARAM)
    (match (map-get? auditors { auditor: tx-sender })
      entry
        (begin
          (map-set auditors { auditor: tx-sender }
            (merge entry { display-name: new-name })
          )
          (ok true)
        )
      ERR-AUDITOR-NOT-FOUND
    )
  )
)

;; ============================================================
;; AUDIT LIFECYCLE
;; ============================================================

;; Client opens an audit engagement for a given auditor
(define-public (create-audit
    (auditor    principal)
    (title      (string-ascii 128))
    (due-blocks uint)
    (req-sigs   uint)
    (scope-hash (buff 32)))
  (let (
    (audit-id (var-get next-audit-id))
  )
    (asserts! (auditor-exists auditor)              ERR-AUDITOR-NOT-FOUND)
    (asserts! (> (len title) u0)                    ERR-INVALID-PARAM)
    (asserts! (> due-blocks u0)                     ERR-INVALID-PARAM)
    (asserts! (>= req-sigs MIN-VERIFIERS-REQUIRED)  ERR-INVALID-PARAM)
    (asserts! (<= req-sigs MAX-VERIFIERS-PER-AUDIT) ERR-INVALID-PARAM)
    (map-set audits
      { audit-id: audit-id }
      {
        auditor:       auditor,
        client:        tx-sender,
        title:         title,
        status:        STATUS-PENDING,
        created-at:    stacks-block-height,
        started-at:    u0,
        due-at:        (+ stacks-block-height due-blocks),
        completed-at:  u0,
        verified-at:   u0,
        finding-count: u0,
        required-sigs: req-sigs,
        sig-count:     u0,
        scope-hash:    scope-hash
      }
    )
    ;; Increment auditor accepted count
    (match (map-get? auditors { auditor: auditor })
      a-entry
        (map-set auditors { auditor: auditor }
          (merge a-entry {
            audits-accepted: (+ (get audits-accepted a-entry) u1)
          })
        )
      false
    )
    (var-set next-audit-id (+ audit-id u1))
    (var-set total-audits  (+ (var-get total-audits) u1))
    (ok audit-id)
  )
)

;; Auditor begins work on a pending audit
(define-public (start-audit (audit-id uint))
  (begin
    (asserts! (audit-exists audit-id) ERR-AUDIT-NOT-FOUND)
    (match (map-get? audits { audit-id: audit-id })
      entry
        (begin
          (asserts! (is-eq tx-sender (get auditor entry)) ERR-NOT-AUDITOR)
          (asserts! (is-eq (get status entry) STATUS-PENDING) ERR-INVALID-STATUS)
          (map-set audits { audit-id: audit-id }
            (merge entry {
              status:     STATUS-IN-PROGRESS,
              started-at: stacks-block-height
            })
          )
          (ok true)
        )
      ERR-AUDIT-NOT-FOUND
    )
  )
)

;; Auditor marks audit as complete
(define-public (complete-audit (audit-id uint))
  (begin
    (asserts! (audit-exists audit-id) ERR-AUDIT-NOT-FOUND)
    (match (map-get? audits { audit-id: audit-id })
      entry
        (begin
          (asserts! (is-eq tx-sender (get auditor entry)) ERR-NOT-AUDITOR)
          (asserts! (is-eq (get status entry) STATUS-IN-PROGRESS) ERR-INVALID-STATUS)
          (let (
            (is-on-time (< stacks-block-height (get due-at entry)))
          )
            (map-set audits { audit-id: audit-id }
              (merge entry {
                status:       STATUS-COMPLETED,
                completed-at: stacks-block-height
              })
            )
            (match (map-get? auditors { auditor: tx-sender })
              a-entry
                (map-set auditors { auditor: tx-sender }
                  (merge a-entry {
                    audits-completed:    (+ (get audits-completed a-entry) u1),
                    on-time-completions: (if is-on-time
                                          (+ (get on-time-completions a-entry) u1)
                                          (get on-time-completions a-entry)),
                    late-completions:    (if is-on-time
                                          (get late-completions a-entry)
                                          (+ (get late-completions a-entry) u1))
                  })
                )
              false
            )
          )
          (ok true)
        )
      ERR-AUDIT-NOT-FOUND
    )
  )
)

;; Cancel an audit (client, auditor, or contract owner)
(define-public (cancel-audit (audit-id uint))
  (begin
    (asserts! (audit-exists audit-id) ERR-AUDIT-NOT-FOUND)
    (match (map-get? audits { audit-id: audit-id })
      entry
        (begin
          (asserts!
            (or (is-eq tx-sender (get client entry))
                (is-eq tx-sender (get auditor entry))
                (is-contract-owner))
            ERR-NOT-AUTHORIZED)
          (asserts!
            (or (is-eq (get status entry) STATUS-PENDING)
                (is-eq (get status entry) STATUS-IN-PROGRESS))
            ERR-AUDIT-CLOSED)
          (map-set audits { audit-id: audit-id }
            (merge entry { status: STATUS-CANCELLED })
          )
          (match (map-get? auditors { auditor: (get auditor entry) })
            a-entry
              (map-set auditors { auditor: (get auditor entry) }
                (merge a-entry {
                  audits-cancelled: (+ (get audits-cancelled a-entry) u1)
                })
              )
            false
          )
          (ok true)
        )
      ERR-AUDIT-NOT-FOUND
    )
  )
)

;; ============================================================
;; FINDINGS MANAGEMENT
;; ============================================================

;; Auditor submits a finding for an active audit
(define-public (submit-finding
    (audit-id    uint)
    (severity    uint)
    (title       (string-ascii 128))
    (detail-hash (buff 32)))
  (begin
    (asserts! (audit-exists audit-id)         ERR-AUDIT-NOT-FOUND)
    (asserts! (<= severity SEVERITY-CRITICAL) ERR-INVALID-PARAM)
    (asserts! (> (len title) u0)              ERR-INVALID-PARAM)
    (match (map-get? audits { audit-id: audit-id })
      audit-entry
        (begin
          (asserts! (is-eq tx-sender (get auditor audit-entry)) ERR-NOT-AUDITOR)
          (asserts!
            (or (is-eq (get status audit-entry) STATUS-IN-PROGRESS)
                (is-eq (get status audit-entry) STATUS-COMPLETED))
            ERR-AUDIT-CLOSED)
          (let (
            (finding-id (var-get next-finding-id))
            (new-count  (+ (get finding-count audit-entry) u1))
          )
            (map-set findings
              { finding-id: finding-id }
              {
                audit-id:    audit-id,
                auditor:     tx-sender,
                severity:    severity,
                title:       title,
                outcome:     OUTCOME-PENDING,
                reported-at: stacks-block-height,
                resolved-at: u0,
                detail-hash: detail-hash,
                resolved-by: none
              }
            )
            (map-set audit-finding-index
              { audit-id: audit-id, index: (get finding-count audit-entry) }
              { finding-id: finding-id }
            )
            (map-set audits { audit-id: audit-id }
              (merge audit-entry { finding-count: new-count })
            )
            (match (map-get? auditors { auditor: tx-sender })
              a-entry
                (map-set auditors { auditor: tx-sender }
                  (merge a-entry {
                    total-findings: (+ (get total-findings a-entry) u1)
                  })
                )
              false
            )
            (var-set next-finding-id (+ finding-id u1))
            (ok finding-id)
          )
        )
      ERR-AUDIT-NOT-FOUND
    )
  )
)

;; Authorized verifier resolves a finding (confirm / dispute / reject)
(define-public (resolve-finding
    (finding-id uint)
    (outcome    uint))
  (begin
    (asserts! (is-authorized-verifier tx-sender)                         ERR-NOT-VERIFIER)
    (asserts! (and (>= outcome OUTCOME-CONFIRMED) (<= outcome OUTCOME-REJECTED)) ERR-INVALID-PARAM)
    (match (map-get? findings { finding-id: finding-id })
      f-entry
        (begin
          (asserts! (is-eq (get outcome f-entry) OUTCOME-PENDING) ERR-ALREADY-VERIFIED)
          (map-set findings { finding-id: finding-id }
            (merge f-entry {
              outcome:     outcome,
              resolved-at: stacks-block-height,
              resolved-by: (some tx-sender)
            })
          )
          (match (map-get? auditors { auditor: (get auditor f-entry) })
            a-entry
              (let (
                (sev (get severity f-entry))
              )
                (map-set auditors { auditor: (get auditor f-entry) }
                  (merge a-entry {
                    confirmed-findings: (if (is-eq outcome OUTCOME-CONFIRMED)
                      (+ (get confirmed-findings a-entry) u1)
                      (get confirmed-findings a-entry)),
                    disputed-findings:  (if (is-eq outcome OUTCOME-DISPUTED)
                      (+ (get disputed-findings a-entry) u1)
                      (get disputed-findings a-entry)),
                    rejected-findings:  (if (is-eq outcome OUTCOME-REJECTED)
                      (+ (get rejected-findings a-entry) u1)
                      (get rejected-findings a-entry)),
                    critical-confirmed: (if (and (is-eq outcome OUTCOME-CONFIRMED) (is-eq sev SEVERITY-CRITICAL))
                      (+ (get critical-confirmed a-entry) u1)
                      (get critical-confirmed a-entry)),
                    high-confirmed:     (if (and (is-eq outcome OUTCOME-CONFIRMED) (is-eq sev SEVERITY-HIGH))
                      (+ (get high-confirmed a-entry) u1)
                      (get high-confirmed a-entry)),
                    medium-confirmed:   (if (and (is-eq outcome OUTCOME-CONFIRMED) (is-eq sev SEVERITY-MEDIUM))
                      (+ (get medium-confirmed a-entry) u1)
                      (get medium-confirmed a-entry)),
                    low-confirmed:      (if (and (is-eq outcome OUTCOME-CONFIRMED) (is-eq sev SEVERITY-LOW))
                      (+ (get low-confirmed a-entry) u1)
                      (get low-confirmed a-entry))
                  })
                )
              )
            false
          )
          (ok true)
        )
      ERR-FINDING-NOT-FOUND
    )
  )
)

;; ============================================================
;; MULTI-SIG AUDIT VERIFICATION
;; ============================================================

;; Authorized verifier signs off on a completed audit
(define-public (sign-audit
    (audit-id      uint)
    (quality-score uint)
    (notes-hash    (buff 32)))
  (begin
    (asserts! (is-authorized-verifier tx-sender) ERR-NOT-VERIFIER)
    (asserts! (<= quality-score MAX-SCORE)        ERR-INVALID-SCORE)
    (asserts! (audit-exists audit-id)             ERR-AUDIT-NOT-FOUND)
    (match (map-get? audits { audit-id: audit-id })
      entry
        (begin
          ;; Auditor cannot verify their own work
          (asserts! (not (is-eq tx-sender (get auditor entry))) ERR-SELF-VERIFY)
          ;; Only completed (or partially-signed) audits may be signed
          (asserts!
            (or (is-eq (get status entry) STATUS-COMPLETED)
                (is-eq (get status entry) STATUS-VERIFIED))
            ERR-AUDIT-NOT-PENDING)
          ;; Prevent duplicate signatures
          (asserts!
            (is-none (map-get? audit-signatures { audit-id: audit-id, verifier: tx-sender }))
            ERR-ALREADY-SIGNED)
          (let (
            (current-count (default-to u0
              (get count (map-get? audit-verifier-count { audit-id: audit-id }))))
          )
            (asserts! (< current-count MAX-VERIFIERS-PER-AUDIT) ERR-MAX-VERIFIERS)
            ;; Persist the signature
            (map-set audit-signatures
              { audit-id: audit-id, verifier: tx-sender }
              {
                signed-at:     stacks-block-height,
                quality-score: quality-score,
                notes-hash:    notes-hash
              }
            )
            ;; Record verifier in positional index
            (map-set audit-verifier-index
              { audit-id: audit-id, index: current-count }
              { verifier: tx-sender }
            )
            (map-set audit-verifier-count
              { audit-id: audit-id }
              { count: (+ current-count u1) }
            )
            ;; Bump verifier stats
            (match (map-get? authorized-verifiers { verifier: tx-sender })
              v-entry
                (map-set authorized-verifiers { verifier: tx-sender }
                  (merge v-entry {
                    audits-verified: (+ (get audits-verified v-entry) u1)
                  })
                )
              false
            )
            (let (
              (new-sig-count (+ (get sig-count entry) u1))
              (threshold     (get required-sigs entry))
              (threshold-met (>= new-sig-count threshold))
            )
              (map-set audits { audit-id: audit-id }
                (merge entry {
                  sig-count:   new-sig-count,
                  status:      (if threshold-met STATUS-VERIFIED (get status entry)),
                  verified-at: (if threshold-met stacks-block-height    (get verified-at entry))
                })
              )
            )
            (ok true)
          )
        )
      ERR-AUDIT-NOT-FOUND
    )
  )
)

;; Flag a completed or verified audit as disputed
(define-public (dispute-audit (audit-id uint))
  (begin
    (asserts! (audit-exists audit-id) ERR-AUDIT-NOT-FOUND)
    (match (map-get? audits { audit-id: audit-id })
      entry
        (begin
          (asserts!
            (or (is-eq tx-sender (get client entry))
                (is-authorized-verifier tx-sender)
                (is-contract-owner))
            ERR-NOT-AUTHORIZED)
          (asserts!
            (or (is-eq (get status entry) STATUS-COMPLETED)
                (is-eq (get status entry) STATUS-VERIFIED))
            ERR-AUDIT-CLOSED)
          (map-set audits { audit-id: audit-id }
            (merge entry { status: STATUS-DISPUTED })
          )
          (ok true)
        )
      ERR-AUDIT-NOT-FOUND
    )
  )
)

;; ============================================================
;; REPUTATION SCORE REFRESH
;; ============================================================

;; Recalculate and persist an auditor's reputation score (callable by anyone)
(define-public (refresh-reputation (auditor principal))
  (begin
    (asserts! (auditor-exists auditor) ERR-AUDITOR-NOT-FOUND)
    (match (map-get? auditors { auditor: auditor })
      entry
        (let (
          (completion-rate  (calc-completion-rate
                              (get audits-completed entry)
                              (get audits-accepted  entry)))
          (accuracy-rate    (calc-accuracy-rate
                              (get confirmed-findings entry)
                              (get total-findings     entry)))
          (timeliness-total (+ (get on-time-completions entry) (get late-completions entry)))
          (timeliness-rate  (calc-timeliness-rate
                              (get on-time-completions entry)
                              (+ (get on-time-completions entry) (get late-completions entry))))
          (experience-bonus (calc-experience-bonus (get audits-completed entry)))
        )
          (let (
            (new-score (compute-reputation
                          completion-rate
                          accuracy-rate
                          timeliness-rate
                          experience-bonus))
          )
            (map-set auditors { auditor: auditor }
              (merge entry {
                reputation-score:  new-score,
                last-score-update: stacks-block-height
              })
            )
            (ok new-score)
          )
        )
      ERR-AUDITOR-NOT-FOUND
    )
  )
)

;; ============================================================
;; READ-ONLY VIEWS
;; ============================================================

(define-read-only (get-auditor (auditor principal))
  (map-get? auditors { auditor: auditor })
)

(define-read-only (get-audit (audit-id uint))
  (map-get? audits { audit-id: audit-id })
)

(define-read-only (get-finding (finding-id uint))
  (map-get? findings { finding-id: finding-id })
)

(define-read-only (get-audit-signature (audit-id uint) (verifier principal))
  (map-get? audit-signatures { audit-id: audit-id, verifier: verifier })
)

(define-read-only (get-verifier-info (verifier principal))
  (map-get? authorized-verifiers { verifier: verifier })
)

(define-read-only (get-audit-verifier-count (audit-id uint))
  (default-to { count: u0 } (map-get? audit-verifier-count { audit-id: audit-id }))
)

(define-read-only (get-audit-verifier-at (audit-id uint) (index uint))
  (map-get? audit-verifier-index { audit-id: audit-id, index: index })
)

(define-read-only (get-finding-at-index (audit-id uint) (index uint))
  (map-get? audit-finding-index { audit-id: audit-id, index: index })
)

(define-read-only (get-total-auditors)
  (var-get total-auditors)
)

(define-read-only (get-total-audits)
  (var-get total-audits)
)

(define-read-only (get-next-audit-id)
  (var-get next-audit-id)
)

(define-read-only (get-next-finding-id)
  (var-get next-finding-id)
)

;; Compute an auditor's reputation components WITHOUT writing (preview)
(define-read-only (preview-reputation (auditor principal))
  (match (map-get? auditors { auditor: auditor })
    entry
      (let (
        (completion-rate  (calc-completion-rate
                            (get audits-completed entry)
                            (get audits-accepted  entry)))
        (accuracy-rate    (calc-accuracy-rate
                            (get confirmed-findings entry)
                            (get total-findings     entry)))
        (timeliness-rate  (calc-timeliness-rate
                            (get on-time-completions entry)
                            (+ (get on-time-completions entry) (get late-completions entry))))
        (experience-bonus (calc-experience-bonus (get audits-completed entry)))
      )
        (some {
          completion-rate:  completion-rate,
          accuracy-rate:    accuracy-rate,
          timeliness-rate:  timeliness-rate,
          experience-bonus: experience-bonus,
          composite-score:  (compute-reputation
                              completion-rate
                              accuracy-rate
                              timeliness-rate
                              experience-bonus)
        })
      )
    none
  )
)

;; Check whether an audit has met its multi-sig threshold
(define-read-only (is-audit-verified (audit-id uint))
  (match (map-get? audits { audit-id: audit-id })
    entry (is-eq (get status entry) STATUS-VERIFIED)
    false
  )
)

;; Summarised auditor stats for dashboard consumption
(define-read-only (get-auditor-stats (auditor principal))
  (match (map-get? auditors { auditor: auditor })
    entry
      (some {
        display-name:       (get display-name entry),
        reputation-score:   (get reputation-score entry),
        audits-completed:   (get audits-completed entry),
        audits-accepted:    (get audits-accepted entry),
        audits-cancelled:   (get audits-cancelled entry),
        total-findings:     (get total-findings entry),
        confirmed-findings: (get confirmed-findings entry),
        rejected-findings:  (get rejected-findings entry),
        critical-confirmed: (get critical-confirmed entry),
        high-confirmed:     (get high-confirmed entry),
        active:             (get active entry)
      })
    none
  )
)
