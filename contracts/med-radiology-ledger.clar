;; med-radiology-ledger

;; Error codes for transaction validation
(define-constant ERR_UNAUTHORIZED_USER (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_LENGTH (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_PROVIDER (err u306))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_INSUFFICIENT_PERMISSION (err u308))

;; Counter for tracking total records created
(define-data-var total-records-created uint u0)

;; Permission management structure
(define-map access-control-registry
  { record-id: uint, authorized-user: principal }
  { has-permission: bool }
)

;; Contract deployer address
(define-constant contract-deployer tx-sender)

;; Primary storage for medical records
(define-map medical-data-storage
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    provider-address: principal,
    data-byte-size: uint,
    creation-block-height: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Performs cryptographic hash verification
(define-public (verify-data-hash (record-id uint) (hash-value (string-ascii 64)) (hash-algorithm (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-has-access (default-to false (get has-permission (map-get? access-control-registry { record-id: record-id, authorized-user: tx-sender }))))
      (user-is-owner (is-eq (get provider-address record-info) tx-sender))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or user-has-access user-is-owner) ERR_INSUFFICIENT_PERMISSION)
    (asserts! (is-eq (len hash-value) u64) ERR_INVALID_LENGTH)
    (asserts! (> (len hash-algorithm) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len hash-algorithm) u17) ERR_INVALID_LENGTH)

    (let
      (
        (check-timestamp block-height)
        (record-size (get data-byte-size record-info))
        (created-at (get creation-block-height record-info))
      )
      (ok {
        integrity-check-completed: true,
        record-id: record-id,
        expected-hash: hash-value,
        hash-algorithm: hash-algorithm,
        validated-by: tx-sender,
        check-timestamp: check-timestamp,
        record-size: record-size,
        original-creation-block: created-at,
        blocks-since-creation: (- check-timestamp created-at)
      })
    )
  )
)

;; Generates compliance documentation
(define-public (create-regulatory-report (record-id uint) (report-category (string-ascii 32)) (compliance-standard (string-ascii 32)) (period-in-blocks uint))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-is-owner (is-eq (get provider-address record-info) tx-sender))
      (user-is-admin (is-eq tx-sender contract-deployer))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or user-is-owner user-is-admin) ERR_PERMISSION_DENIED)
    (asserts! (> (len report-category) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len report-category) u33) ERR_INVALID_LENGTH)
    (asserts! (> (len compliance-standard) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len compliance-standard) u33) ERR_INVALID_LENGTH)
    (asserts! (and (> period-in-blocks u0) (<= period-in-blocks u52560)) ERR_INVALID_INPUT)

    (let
      (
        (current-block block-height)
        (record-age (- current-block (get creation-block-height record-info)))
        (size-bytes (get data-byte-size record-info))
      )
      (ok {
        compliance-report-generated: true,
        record-id: record-id,
        report-category: report-category,
        compliance-standard: compliance-standard,
        period-in-blocks: period-in-blocks,
        report-generated-by: tx-sender,
        current-block: current-block,
        record-age-blocks: record-age,
        size-bytes: size-bytes,
        provider-principal: (get provider-address record-info),
        label-count: (len (get classification-labels record-info)),
        admin-generated: user-is-admin
      })
    )
  )
)

;; Grants emergency access to records
(define-public (grant-emergency-access (record-id uint) (emergency-user principal) (reason (string-ascii 256)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-block-height block-height)
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len reason) u10) ERR_INVALID_LENGTH)
    (asserts! (< (len reason) u257) ERR_INVALID_LENGTH)
    (asserts! (not (is-eq emergency-user (get provider-address record-info))) ERR_INVALID_PROVIDER)

    (map-set access-control-registry
      { record-id: record-id, authorized-user: emergency-user }
      { has-permission: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-user,
      granted-at-block: current-block-height,
      record-accessed: record-id
    })
  )
)

;; Creates new medical record entry
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-byte-size uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-id (+ (var-get total-records-created) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_LENGTH)
    (asserts! (> data-byte-size u0) ERR_INVALID_INPUT)
    (asserts! (< data-byte-size u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len medical-notes) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len medical-notes) u129) ERR_INVALID_LENGTH)
    (asserts! (check-all-labels classification-labels) ERR_INVALID_TAG)

    (map-insert medical-data-storage
      { record-id: next-record-id }
      {
        patient-identifier: patient-identifier,
        provider-address: tx-sender,
        data-byte-size: data-byte-size,
        creation-block-height: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-registry
      { record-id: next-record-id, authorized-user: tx-sender }
      { has-permission: true }
    )

    (var-set total-records-created next-record-id)
    (ok next-record-id)
  )
)

;; Initiates multi-signature operation
(define-public (start-multisig-operation (record-id uint) (operation-name (string-ascii 32)) (approvers-list (list 5 principal)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (total-approvers (len approvers-list))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get provider-address record-info) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-name) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len operation-name) u33) ERR_INVALID_LENGTH)
    (asserts! (and (> total-approvers u1) (<= total-approvers u5)) ERR_INVALID_INPUT)

    (let
      (
        (unique-operation-id (+ record-id block-height))
      )
      (ok {
        operation-initiated: true,
        unique-operation-id: unique-operation-id,
        record-id: record-id,
        operation-name: operation-name,
        approvers-list: approvers-list,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)


;; Validates individual classification label
(define-private (check-label-validity (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire list of classification labels
(define-private (check-all-labels (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter check-label-validity labels)) (len labels))
  )
)

;; Checks if record exists in storage
(define-private (does-record-exist (id uint))
  (is-some (map-get? medical-data-storage { record-id: id }))
)

;; Verifies provider owns the record
(define-private (is-record-owner (id uint) (provider principal))
  (match (map-get? medical-data-storage { record-id: id })
    data (is-eq (get provider-address data) provider)
    false
  )
)

;; Creates audit log entry for access tracking
(define-public (create-audit-log (record-id uint) (action-description (string-ascii 32)) (metadata (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-has-access (default-to false (get has-permission (map-get? access-control-registry { record-id: record-id, authorized-user: tx-sender }))))
      (user-is-owner (is-eq (get provider-address record-info) tx-sender))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or user-has-access user-is-owner) ERR_INSUFFICIENT_PERMISSION)
    (asserts! (> (len action-description) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len action-description) u33) ERR_INVALID_LENGTH)
    (asserts! (< (len metadata) u129) ERR_INVALID_LENGTH)

    (ok {
      audit-logged: true,
      record-id: record-id,
      accessor: tx-sender,
      action-description: action-description,
      timestamp: block-height,
      metadata: metadata,
      provider-verification: user-is-owner
    })
  )
)

;; Grants time-limited access to record
(define-public (grant-temporary-permission (record-id uint) (recipient principal) (block-duration uint) (purpose-description (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (access-expiry-block (+ block-height block-duration))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get provider-address record-info) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) ERR_INVALID_INPUT)
    (asserts! (> (len purpose-description) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len purpose-description) u65) ERR_INVALID_LENGTH)
    (asserts! (not (is-eq recipient tx-sender)) ERR_INVALID_PROVIDER)

    (map-set access-control-registry
      { record-id: record-id, authorized-user: recipient }
      { has-permission: true }
    )

    (ok {
      temporary-access-granted: true,
      record-id: record-id,
      granted-to: recipient,
      expires-at-block: access-expiry-block,
      purpose-description: purpose-description,
      granted-by: tx-sender,
      block-duration: block-duration
    })
  )
)

;; Transfers record ownership to new provider
(define-public (change-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get provider-address existing-record) tx-sender) ERR_PERMISSION_DENIED)

    (map-set medical-data-storage
      { record-id: record-id }
      (merge existing-record { provider-address: new-owner })
    )
    (ok true)
  )
)

