;; ========================
;; CONSTANTS
;; ========================

(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED    (err u100))
(define-constant ERR-ALREADY-VERIFIER  (err u101))
(define-constant ERR-NOT-VERIFIER      (err u102))
(define-constant ERR-ALREADY-VERIFIED  (err u103))
(define-constant ERR-NOT-FOUND         (err u104))
(define-constant ERR-INVALID-INPUT     (err u105))
(define-constant ERR-EXPIRED           (err u106))
(define-constant ERR-INVALID-TIER      (err u107))

;; Verification tiers encoded as uint
(define-constant TIER-BASIC        u1)
(define-constant TIER-INTERMEDIATE u2)
(define-constant TIER-FULL         u3)

;; Minimum attestation window (~7 days in blocks)
(define-constant MIN-EXPIRY-WINDOW u1008)

;; ========================
;; DATA MAPS & VARS
;; ========================

(define-data-var total-verified uint u0)
(define-data-var total-verifiers uint u0)

;; Trusted verifier registry
(define-map verifiers
  { addr: principal }
  {
    name:       (string-ascii 64),
    active:     bool,
    added-at:   uint,
    issued:     uint
  }
)

;; Identity attestation records
(define-map identities
  { subject: principal }
  {
    verifier:     principal,
    tier:         uint,
    attested-at:  uint,
    expires-at:   uint,
    revoked:      bool,
    reference:    (string-ascii 32)
  }
)

;; Index of all subjects a verifier has attested
(define-map verifier-issued
  { verifier: principal, subject: principal }
  { attested: bool }
)

;; ========================
;; PRIVATE HELPERS
;; ========================

(define-private (is-verifier (addr principal))
  (match (map-get? verifiers { addr: addr })
    v (get active v)
    false
  )
)

(define-private (is-valid-tier (tier uint))
  (or
    (is-eq tier TIER-BASIC)
    (is-eq tier TIER-INTERMEDIATE)
    (is-eq tier TIER-FULL)
  )
)

(define-private (attestation-valid (subject principal))
  (match (map-get? identities { subject: subject })
    record (and
      (not (get revoked record))
      (>= (get expires-at record) stacks-block-height)
    )
    false
  )
)

(define-private (increment-issued (verifier principal))
  (match (map-get? verifiers { addr: verifier })
    v (map-set verifiers { addr: verifier }
        (merge v { issued: (+ (get issued v) u1) }))
    false
  )
)

;; ========================
;; ADMIN FUNCTIONS
;; ========================

(define-public (add-verifier (addr principal) (name (string-ascii 64)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-verifier addr))         ERR-ALREADY-VERIFIER)
    (asserts! (> (len name) u0)                ERR-INVALID-INPUT)
    (map-set verifiers { addr: addr }
      {
        name:     name,
        active:   true,
        added-at: stacks-block-height,
        issued:   u0
      }
    )
    (var-set total-verifiers (+ (var-get total-verifiers) u1))
    (ok true)
  )
)

(define-public (remove-verifier (addr principal))
  (let ((v (unwrap! (map-get? verifiers { addr: addr }) ERR-NOT-FOUND)))
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (get active v)                   ERR-NOT-VERIFIER)
    (map-set verifiers { addr: addr }
      (merge v { active: false })
    )
    (var-set total-verifiers (- (var-get total-verifiers) u1))
    (ok true)
  )
)

;; ========================
;; VERIFIER FUNCTIONS
;; ========================

(define-public (attest-identity
    (subject   principal)
    (tier      uint)
    (duration  uint)
    (reference (string-ascii 32))
  )
  (begin
    (asserts! (is-verifier tx-sender)                               ERR-NOT-VERIFIER)
    (asserts! (is-valid-tier tier)                                  ERR-INVALID-TIER)
    (asserts! (>= duration MIN-EXPIRY-WINDOW)                       ERR-INVALID-INPUT)
    (asserts! (> (len reference) u0)                                ERR-INVALID-INPUT)
    (asserts! (not (attestation-valid subject))                     ERR-ALREADY-VERIFIED)

    (map-set identities { subject: subject }
      {
        verifier:    tx-sender,
        tier:        tier,
        attested-at: stacks-block-height,
        expires-at:  (+ stacks-block-height duration),
        revoked:     false,
        reference:   reference
      }
    )
    (map-set verifier-issued
      { verifier: tx-sender, subject: subject }
      { attested: true }
    )
    (increment-issued tx-sender)
    (var-set total-verified (+ (var-get total-verified) u1))
    (ok true)
  )
)

(define-public (revoke-attestation (subject principal))
  (let (
    (record (unwrap! (map-get? identities { subject: subject }) ERR-NOT-FOUND))
  )
    (asserts! (is-verifier tx-sender)               ERR-NOT-VERIFIER)
    (asserts! (is-eq tx-sender (get verifier record)) ERR-NOT-AUTHORIZED)
    (asserts! (not (get revoked record))            ERR-NOT-FOUND)
    (map-set identities { subject: subject }
      (merge record { revoked: true })
    )
    (var-set total-verified (- (var-get total-verified) u1))
    (ok true)
  )
)

(define-public (update-attestation
    (subject  principal)
    (tier     uint)
    (duration uint)
    (reference (string-ascii 32))
  )
  (let (
    (record (unwrap! (map-get? identities { subject: subject }) ERR-NOT-FOUND))
  )
    (asserts! (is-verifier tx-sender)                  ERR-NOT-VERIFIER)
    (asserts! (is-eq tx-sender (get verifier record))  ERR-NOT-AUTHORIZED)
    (asserts! (is-valid-tier tier)                     ERR-INVALID-TIER)
    (asserts! (>= duration MIN-EXPIRY-WINDOW)          ERR-INVALID-INPUT)
    (asserts! (> (len reference) u0)                   ERR-INVALID-INPUT)
    (map-set identities { subject: subject }
      (merge record
        {
          tier:       tier,
          expires-at: (+ stacks-block-height duration),
          revoked:    false,
          reference:  reference
        }
      )
    )
    (ok true)
  )
)

;; ========================
;; READ-ONLY FUNCTIONS
;; ========================

(define-read-only (is-verified (subject principal))
  (attestation-valid subject)
)

(define-read-only (get-identity (subject principal))
  (map-get? identities { subject: subject })
)

(define-read-only (get-verifier (addr principal))
  (map-get? verifiers { addr: addr })
)

(define-read-only (get-tier (subject principal))
  (match (map-get? identities { subject: subject })
    record (if (attestation-valid subject)
      (ok (get tier record))
      ERR-EXPIRED
    )
    ERR-NOT-FOUND
  )
)

(define-read-only (get-stats)
  {
    total-verified: (var-get total-verified),
    total-verifiers: (var-get total-verifiers)
  }
)