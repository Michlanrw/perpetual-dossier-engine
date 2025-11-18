;; perpetual-dossier-engine

;; ========================================
;; DEPLOYER IDENTIFICATION
;; ========================================
(define-constant PROTOCOL_AUTHORITY tx-sender)

;; ========================================
;; STATE MANAGEMENT
;; ========================================
(define-data-var ledger-entry-counter uint u0)

;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================
(define-constant ERR_RECORD_ABSENT (err u401))
(define-constant ERR_RECORD_EXISTS (err u402)) 
(define-constant ERR_TITLE_CONSTRAINT (err u403))
(define-constant ERR_VALUE_CONSTRAINT (err u404))
(define-constant ERR_FORBIDDEN_ACCESS (err u405))
(define-constant ERR_CATEGORY_CONSTRAINT (err u406))
(define-constant ERR_DISALLOWED_OPERATION (err u407))
(define-constant ERR_ACCESS_REVOKED (err u408))
(define-constant ERR_VALIDATION_ERROR (err u409))
(define-constant ERR_ADDRESS_CONSTRAINT (err u410))
(define-constant ERR_WATCHER_RUNNING (err u411))
(define-constant ERR_WATCHER_STOPPED (err u412))

;; ========================================
;; DATA STRUCTURE DEFINITIONS
;; ========================================

(define-map ledger-vault-storage
  { ledger-entry-id: uint }
  {
    title: (string-ascii 64),
    controller: principal,
    value: uint,
    creation-block: uint,
    category-tag: (string-ascii 32),
    descriptor: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

(define-map access-control-table
  { ledger-entry-id: uint, accessor: principal }
  { 
    authorized: bool,
    authorizer: principal,
    authorized-block: uint
  }
)

(define-map watcher-activity-log
  { watcher: principal, ledger-entry-id: uint }
  {
    activation-block: uint,
    last-ping-block: uint
  }
)


;; ========================================
;; READ-ONLY QUERY INTERFACES
;; ========================================

(define-read-only (query-watcher-status (ledger-entry-id uint))
  (ok (watcher-status-check ledger-entry-id tx-sender))
)

(define-read-only (query-access-status (ledger-entry-id uint) (accessor principal))
  (ok (access-granted-check ledger-entry-id accessor))
)

;; ========================================
;; LEDGER ENTRY CREATION
;; ========================================

(define-public (register-ledger-entry (title (string-ascii 64)) (value uint) (category-tag (string-ascii 32)) 
                                      (descriptor (string-ascii 128)) (metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (new-ledger-id (+ (var-get ledger-entry-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len title) u65) ERR_TITLE_CONSTRAINT)
    (asserts! (> value u0) ERR_VALUE_CONSTRAINT)
    (asserts! (< value u1000000000) ERR_VALUE_CONSTRAINT)
    (asserts! (> (len category-tag) u0) ERR_CATEGORY_CONSTRAINT)
    (asserts! (< (len category-tag) u33) ERR_CATEGORY_CONSTRAINT)
    (asserts! (> (len descriptor) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len descriptor) u129) ERR_TITLE_CONSTRAINT)
    (asserts! (validate-tag-collection metadata-tags) ERR_TITLE_CONSTRAINT)

    (map-insert ledger-vault-storage
      { ledger-entry-id: new-ledger-id }
      {
        title: title,
        controller: tx-sender,
        value: value,
        creation-block: block-height,
        category-tag: category-tag,
        descriptor: descriptor,
        metadata-tags: metadata-tags
      }
    )

    (map-insert access-control-table
      { ledger-entry-id: new-ledger-id, accessor: tx-sender }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorized-block: block-height
      }
    )
    (var-set ledger-entry-counter new-ledger-id)
    (ok new-ledger-id)
  )
)

;; ========================================
;; LEDGER ENTRY MODIFICATION
;; ========================================

(define-public (update-ledger-metadata (ledger-entry-id uint) (title (string-ascii 64)) (value uint) 
                                           (category-tag (string-ascii 32)) (descriptor (string-ascii 128)) 
                                           (metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get controller vault-record) tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (> (len title) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len title) u65) ERR_TITLE_CONSTRAINT)
    (asserts! (> value u0) ERR_VALUE_CONSTRAINT)
    (asserts! (< value u1000000000) ERR_VALUE_CONSTRAINT)
    (asserts! (> (len category-tag) u0) ERR_CATEGORY_CONSTRAINT)
    (asserts! (< (len category-tag) u33) ERR_CATEGORY_CONSTRAINT)
    (asserts! (> (len descriptor) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len descriptor) u129) ERR_TITLE_CONSTRAINT)
    (asserts! (validate-tag-collection metadata-tags) ERR_TITLE_CONSTRAINT)

    (map-set ledger-vault-storage
      { ledger-entry-id: ledger-entry-id }
      (merge vault-record { 
        title: title, 
        value: value, 
        category-tag: category-tag, 
        descriptor: descriptor, 
        metadata-tags: metadata-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; CONTROLLER TRANSFER
;; ========================================

(define-public (transfer-entry-control (ledger-entry-id uint) (successor principal))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (controller-match-check ledger-entry-id tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (not (is-eq successor tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (address-validity-check successor) ERR_ADDRESS_CONSTRAINT)

    (map-set ledger-vault-storage
      { ledger-entry-id: ledger-entry-id }
      (merge vault-record { controller: successor })
    )

    (map-set access-control-table
      { ledger-entry-id: ledger-entry-id, accessor: successor }
      {
        authorized: true,
        authorizer: tx-sender,
        authorized-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; LEDGER ENTRY DELETION
;; ========================================

(define-public (remove-ledger-entry (ledger-entry-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get controller vault-record) tx-sender) ERR_FORBIDDEN_ACCESS)

    (map-delete ledger-vault-storage { ledger-entry-id: ledger-entry-id })
    (ok true)
  )
)

;; ========================================
;; ACCESS CONTROL MECHANISMS
;; ========================================

(define-public (authorize-accessor (ledger-entry-id uint) (accessor principal))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (controller-match-check ledger-entry-id tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-control-table
      { ledger-entry-id: ledger-entry-id, accessor: accessor }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorized-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-accessor-rights (ledger-entry-id uint) (accessor principal))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
      (access-record (unwrap! (map-get? access-control-table { ledger-entry-id: ledger-entry-id, accessor: accessor }) ERR_FORBIDDEN_ACCESS))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (controller-match-check ledger-entry-id tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-control-table { ledger-entry-id: ledger-entry-id, accessor: accessor })
    (if (watcher-status-check ledger-entry-id accessor)
      (map-delete watcher-activity-log { watcher: accessor, ledger-entry-id: ledger-entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; WATCHER LIFECYCLE MANAGEMENT
;; ========================================

(define-public (start-entry-watcher (ledger-entry-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (access-granted-check ledger-entry-id tx-sender) ERR_ACCESS_REVOKED)
    (asserts! (not (watcher-status-check ledger-entry-id tx-sender)) ERR_WATCHER_RUNNING)

    (map-insert watcher-activity-log
      { watcher: tx-sender, ledger-entry-id: ledger-entry-id }
      {
        activation-block: block-height,
        last-ping-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (stop-entry-watcher (ledger-entry-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (watcher-status-check ledger-entry-id tx-sender) ERR_WATCHER_STOPPED)

    (map-delete watcher-activity-log { watcher: tx-sender, ledger-entry-id: ledger-entry-id })
    (ok true)
  )
)

;; ========================================
;; ADVANCED VERIFICATION PROCEDURES
;; ========================================

(define-public (perform-cryptographic-check (ledger-entry-id uint) (check-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
      (access-record (unwrap! (map-get? access-control-table { ledger-entry-id: ledger-entry-id, accessor: tx-sender }) ERR_ACCESS_REVOKED))
      (computed-hash (+ ledger-entry-id block-height (get value vault-record)))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (access-granted-check ledger-entry-id tx-sender) ERR_ACCESS_REVOKED)
    (asserts! (> (len operation-label) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len operation-label) u33) ERR_TITLE_CONSTRAINT)
    (asserts! (> check-code u0) ERR_VALIDATION_ERROR)

    (asserts! (is-eq (mod computed-hash u1000) (mod check-code u1000)) ERR_VALIDATION_ERROR)

    (map-set access-control-table
      { ledger-entry-id: ledger-entry-id, accessor: tx-sender }
      (merge access-record { authorized-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (create-audit-trail (ledger-entry-id uint) (interaction-type (string-ascii 32)) (trail-notes (string-ascii 96)))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (access-granted-check ledger-entry-id tx-sender) ERR_ACCESS_REVOKED)
    (asserts! (> (len interaction-type) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len interaction-type) u33) ERR_TITLE_CONSTRAINT)
    (asserts! (> (len trail-notes) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len trail-notes) u97) ERR_TITLE_CONSTRAINT)

    (map-set access-control-table
      { ledger-entry-id: ledger-entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorized-block: block-height
      }
    )

    (ok block-height)
  )
)


;; ========================================
;; VALIDATION UTILITIES
;; ========================================

(define-private (entry-exists-check (ledger-entry-id uint))
  (is-some (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }))
)

(define-private (controller-match-check (ledger-entry-id uint) (invoker principal))
  (match (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id })
    vault-record (is-eq (get controller vault-record) invoker)
    false
  )
)

(define-private (address-validity-check (invoker principal))
  (not (is-eq invoker 'ST000000000000000000002AMW42H))
)

(define-private (access-granted-check (ledger-entry-id uint) (accessor principal))
  (match (map-get? access-control-table { ledger-entry-id: ledger-entry-id, accessor: accessor })
    access-record (get authorized access-record)
    false
  )
)

(define-private (watcher-status-check (ledger-entry-id uint) (watcher principal))
  (is-some (map-get? watcher-activity-log { watcher: watcher, ledger-entry-id: ledger-entry-id }))
)

;; ========================================
;; METADATA TAG VALIDATION
;; ========================================

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; INTEGRITY VALIDATION
;; ========================================

(define-public (validate-entry-integrity (ledger-entry-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
      (controller-access (map-get? access-control-table { ledger-entry-id: ledger-entry-id, accessor: (get controller vault-record) }))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (controller-match-check ledger-entry-id tx-sender) ERR_FORBIDDEN_ACCESS)

    (asserts! (is-some controller-access) ERR_ACCESS_REVOKED)
    (asserts! (and (> (len (get title vault-record)) u0) (< (len (get title vault-record)) u65)) ERR_TITLE_CONSTRAINT)
    (asserts! (and (> (get value vault-record) u0) (< (get value vault-record) u1000000000)) ERR_VALUE_CONSTRAINT)
    (asserts! (and (> (len (get category-tag vault-record)) u0) (< (len (get category-tag vault-record)) u33)) ERR_CATEGORY_CONSTRAINT)
    (asserts! (and (> (len (get descriptor vault-record)) u0) (< (len (get descriptor vault-record)) u129)) ERR_TITLE_CONSTRAINT)
    (asserts! (validate-tag-collection (get metadata-tags vault-record)) ERR_TITLE_CONSTRAINT)

    (ok true)
  )
)

;; ========================================
;; BULK ACCESS REVOCATION
;; ========================================

(define-public (revoke-all-access-rights (ledger-entry-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (controller-match-check ledger-entry-id tx-sender) ERR_FORBIDDEN_ACCESS)

    (map-set access-control-table
      { ledger-entry-id: ledger-entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorized-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; EMERGENCY OVERRIDE PROCEDURE
;; ========================================

(define-public (force-controller-override (ledger-entry-id uint) (successor principal) (justification (string-ascii 64)))
  (let
    (
      (vault-record (unwrap! (map-get? ledger-vault-storage { ledger-entry-id: ledger-entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (is-eq tx-sender PROTOCOL_AUTHORITY) ERR_FORBIDDEN_ACCESS)
    (asserts! (entry-exists-check ledger-entry-id) ERR_RECORD_ABSENT)
    (asserts! (address-validity-check successor) ERR_ADDRESS_CONSTRAINT)
    (asserts! (> (len justification) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len justification) u65) ERR_TITLE_CONSTRAINT)
    (asserts! (not (is-eq successor (get controller vault-record))) ERR_VALIDATION_ERROR)

    (map-set ledger-vault-storage
      { ledger-entry-id: ledger-entry-id }
      (merge vault-record { controller: successor })
    )

    (map-set access-control-table
      { ledger-entry-id: ledger-entry-id, accessor: successor }
      {
        authorized: true,
        authorizer: PROTOCOL_AUTHORITY,
        authorized-block: block-height
      }
    )
    (ok true)
  )
)

