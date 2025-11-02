;; Credential Issuer Contract
;; Issues verifiable credentials with cryptographic signatures and manages revocations

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-credential-exists (err u102))
(define-constant err-credential-not-found (err u103))
(define-constant err-already-revoked (err u104))
(define-constant err-issuer-not-found (err u105))
(define-constant err-issuer-inactive (err u106))
(define-constant err-invalid-data (err u107))
(define-constant err-not-issuer (err u108))

;; Data Variables
(define-data-var credential-count uint u0)
(define-data-var issuer-count uint u0)
(define-data-var total-revoked uint u0)

;; Data Maps
(define-map issuers
  principal
  {
    name: (string-ascii 100),
    active: bool,
    total-issued: uint,
    registration-block: uint
  }
)

(define-map credentials
  uint
  {
    issuer: principal,
    recipient: principal,
    credential-type: (string-ascii 50),
    credential-hash: (buff 32),
    issue-date: uint,
    expiry-date: (optional uint),
    revoked: bool,
    revocation-date: (optional uint),
    revocation-reason: (optional (string-ascii 200)),
    metadata: (string-ascii 500)
  }
)

(define-map recipient-credentials
  { recipient: principal, index: uint }
  uint
)

(define-map recipient-credential-count
  principal
  uint
)

(define-map issuer-credentials
  { issuer: principal, index: uint }
  uint
)

;; Private Functions

(define-private (is-contract-owner)
  (is-eq tx-sender contract-owner)
)

(define-private (is-issuer (address principal))
  (match (map-get? issuers address)
    issuer-data (and (get active issuer-data) true)
    false
  )
)

(define-private (is-credential-issuer (credential-id uint) (issuer principal))
  (match (map-get? credentials credential-id)
    credential-data (is-eq (get issuer credential-data) issuer)
    false
  )
)

;; Public Functions

;; Register new issuer
(define-public (register-issuer (issuer principal) (name (string-ascii 100)))
  (begin
    (asserts! (is-contract-owner) err-owner-only)
    (asserts! (> (len name) u0) err-invalid-data)
    
    (map-set issuers issuer {
      name: name,
      active: true,
      total-issued: u0,
      registration-block: stacks-block-height
    })
    
    (var-set issuer-count (+ (var-get issuer-count) u1))
    (ok true)
  )
)

;; Deactivate issuer
(define-public (deactivate-issuer (issuer principal))
  (begin
    (asserts! (is-contract-owner) err-owner-only)
    
    (match (map-get? issuers issuer)
      issuer-data
        (begin
          (map-set issuers issuer
            (merge issuer-data { active: false })
          )
          (ok true)
        )
      err-issuer-not-found
    )
  )
)

;; Issue new credential
(define-public (issue-credential
  (recipient principal)
  (credential-type (string-ascii 50))
  (credential-hash (buff 32))
  (expiry-date (optional uint))
  (metadata (string-ascii 500))
)
  (let
    (
      (credential-id (var-get credential-count))
      (recipient-count (default-to u0 (map-get? recipient-credential-count recipient)))
    )
    (asserts! (is-issuer tx-sender) err-not-issuer)
    (asserts! (> (len credential-type) u0) err-invalid-data)
    
    ;; Create credential
    (map-set credentials credential-id {
      issuer: tx-sender,
      recipient: recipient,
      credential-type: credential-type,
      credential-hash: credential-hash,
      issue-date: stacks-block-height,
      expiry-date: expiry-date,
      revoked: false,
      revocation-date: none,
      revocation-reason: none,
      metadata: metadata
    })
    
    ;; Update recipient credential mapping
    (map-set recipient-credentials
      { recipient: recipient, index: recipient-count }
      credential-id
    )
    (map-set recipient-credential-count recipient (+ recipient-count u1))
    
    ;; Update issuer stats
    (match (map-get? issuers tx-sender)
      issuer-data
        (map-set issuers tx-sender
          (merge issuer-data { total-issued: (+ (get total-issued issuer-data) u1) })
        )
      false
    )
    
    ;; Update issuer credential mapping
    (match (map-get? issuers tx-sender)
      issuer-data
        (map-set issuer-credentials
          { issuer: tx-sender, index: (get total-issued issuer-data) }
          credential-id
        )
      false
    )
    
    (var-set credential-count (+ credential-id u1))
    (ok credential-id)
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-id uint) (reason (string-ascii 200)))
  (match (map-get? credentials credential-id)
    credential-data
      (begin
        (asserts! (is-credential-issuer credential-id tx-sender) err-not-authorized)
        (asserts! (not (get revoked credential-data)) err-already-revoked)
        
        (map-set credentials credential-id
          (merge credential-data {
            revoked: true,
            revocation-date: (some stacks-block-height),
            revocation-reason: (some reason)
          })
        )
        
        (var-set total-revoked (+ (var-get total-revoked) u1))
        (ok true)
      )
    err-credential-not-found
  )
)

;; Batch issue credentials
(define-public (batch-issue-credential
  (recipients (list 10 principal))
  (credential-type (string-ascii 50))
  (credential-hash (buff 32))
  (expiry-date (optional uint))
  (metadata (string-ascii 500))
)
  (begin
    (asserts! (is-issuer tx-sender) err-not-issuer)
    (ok (map issue-single-credential recipients))
  )
)

(define-private (issue-single-credential (recipient principal))
  (let
    (
      (credential-id (var-get credential-count))
      (recipient-count (default-to u0 (map-get? recipient-credential-count recipient)))
    )
    (map-set credentials credential-id {
      issuer: tx-sender,
      recipient: recipient,
      credential-type: "batch-credential",
      credential-hash: 0x00,
      issue-date: stacks-block-height,
      expiry-date: none,
      revoked: false,
      revocation-date: none,
      revocation-reason: none,
      metadata: ""
    })
    
    (map-set recipient-credentials
      { recipient: recipient, index: recipient-count }
      credential-id
    )
    (map-set recipient-credential-count recipient (+ recipient-count u1))
    
    (var-set credential-count (+ credential-id u1))
    credential-id
  )
)

;; Read-only Functions

(define-read-only (get-credential (credential-id uint))
  (map-get? credentials credential-id)
)

(define-read-only (verify-credential (credential-id uint))
  (match (map-get? credentials credential-id)
    credential-data
      (ok {
        valid: (not (get revoked credential-data)),
        issuer: (get issuer credential-data),
        recipient: (get recipient credential-data),
        issue-date: (get issue-date credential-data),
        revoked: (get revoked credential-data)
      })
    err-credential-not-found
  )
)

(define-read-only (is-credential-valid (credential-id uint))
  (match (map-get? credentials credential-id)
    credential-data
      (ok (and
        (not (get revoked credential-data))
        (match (get expiry-date credential-data)
          expiry (< stacks-block-height expiry)
          true
        )
      ))
    err-credential-not-found
  )
)

(define-read-only (get-issuer-info (issuer principal))
  (map-get? issuers issuer)
)

(define-read-only (get-recipient-credentials (recipient principal))
  (ok (default-to u0 (map-get? recipient-credential-count recipient)))
)

(define-read-only (get-recipient-credential-by-index (recipient principal) (index uint))
  (map-get? recipient-credentials { recipient: recipient, index: index })
)

(define-read-only (get-total-credentials)
  (ok (var-get credential-count))
)

(define-read-only (get-total-issuers)
  (ok (var-get issuer-count))
)

(define-read-only (get-total-revoked)
  (ok (var-get total-revoked))
)

(define-read-only (check-issuer-status (issuer principal))
  (ok (is-issuer issuer))
)

;; title: credential-issuer
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

