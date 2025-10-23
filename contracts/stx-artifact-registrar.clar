;; stx-artifact-registrar
;; Core system response codes for operation feedback
(define-constant ERR_ITEM_MISSING (err u301))
(define-constant ERR_DUPLICATE_REGISTRATION (err u302))
(define-constant ERR_NAME_VALIDATION_FAILED (err u303))
(define-constant ERR_WEIGHT_LIMIT_EXCEEDED (err u304))
(define-constant ERR_CUSTODIAN_UNAUTHORIZED (err u305))
(define-constant ERR_LOCATION_CODE_INVALID (err u306))
(define-constant ERR_OPERATION_RESTRICTED (err u307))
(define-constant ERR_VIEW_PERMISSION_DENIED (err u308))
(define-constant ERR_TOKEN_VERIFICATION_FAILED (err u309))
(define-constant ERR_ADDRESS_FORMAT_ERROR (err u310))
(define-constant ERR_COLLECTION_DUPLICATE (err u311))
(define-constant ERR_COLLECTION_ITEM_ABSENT (err u312))

;; Global system metrics
(define-data-var registry-item-count uint u0)

;; Central registry for artifact records
(define-map artifact-records
  { item-id: uint }
  {
    item-name: (string-ascii 64),
    custodian-address: principal,
    mass-measurement: uint,
    recorded-at-block: uint,
    source-location: (string-ascii 32),
    description-text: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; System authority configuration
(define-constant PRIMARY_ADMIN tx-sender)

;; Permission management for artifact viewing
(define-map view-permissions
  { item-id: uint, accessor-address: principal }
  { 
    can-view: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; Personal collection tracking for users
(define-map user-collections
  { user-address: principal, item-id: uint }
  {
    added-at-block: uint,
    updated-at-block: uint
  }
)

;; Validation helper for label format
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Verify item exists in registry
(define-private (item-exists (id uint))
  (is-some (map-get? artifact-records { item-id: id }))
)

;; Verify user has custodian rights
(define-private (is-custodian (id uint) (addr principal))
  (match (map-get? artifact-records { item-id: id })
    record (is-eq (get custodian-address record) addr)
    false
  )
)

;; Check if user can view item
(define-private (has-view-access (id uint) (addr principal))
  (match (map-get? view-permissions { item-id: id, accessor-address: addr })
    permission (get can-view permission)
    false
  )
)


;; Validation helper for complete label set
(define-private (validate-label-collection (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Check if address format is acceptable
(define-private (is-valid-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check if item is in user collection
(define-private (in-user-collection (id uint) (addr principal))
  (is-some (map-get? user-collections { user-address: addr, item-id: id }))
)

;; Primary registration function for new artifacts
(define-public (register-new-artifact (name (string-ascii 64)) (weight uint) (location (string-ascii 32)) 
                                      (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get registry-item-count) u1))
    )
    (asserts! (> (len name) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len name) u65) ERR_NAME_VALIDATION_FAILED)
    (asserts! (> weight u0) ERR_WEIGHT_LIMIT_EXCEEDED)
    (asserts! (< weight u1000000000) ERR_WEIGHT_LIMIT_EXCEEDED)
    (asserts! (> (len location) u0) ERR_LOCATION_CODE_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_CODE_INVALID)
    (asserts! (> (len description) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len description) u129) ERR_NAME_VALIDATION_FAILED)
    (asserts! (validate-label-collection labels) ERR_NAME_VALIDATION_FAILED)

    (map-insert artifact-records
      { item-id: new-id }
      {
        item-name: name,
        custodian-address: tx-sender,
        mass-measurement: weight,
        recorded-at-block: block-height,
        source-location: location,
        description-text: description,
        classification-labels: labels
      }
    )

    (map-insert view-permissions
      { item-id: new-id, accessor-address: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (var-set registry-item-count new-id)
    (ok new-id)
  )
)

;; Update existing artifact information
(define-public (update-artifact-details (id uint) (name (string-ascii 64)) (weight uint) 
                                        (location (string-ascii 32)) (description (string-ascii 128)) 
                                        (labels (list 10 (string-ascii 32))))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get custodian-address current-record) tx-sender) ERR_CUSTODIAN_UNAUTHORIZED)
    (asserts! (> (len name) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len name) u65) ERR_NAME_VALIDATION_FAILED)
    (asserts! (> weight u0) ERR_WEIGHT_LIMIT_EXCEEDED)
    (asserts! (< weight u1000000000) ERR_WEIGHT_LIMIT_EXCEEDED)
    (asserts! (> (len location) u0) ERR_LOCATION_CODE_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_CODE_INVALID)
    (asserts! (> (len description) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len description) u129) ERR_NAME_VALIDATION_FAILED)
    (asserts! (validate-label-collection labels) ERR_NAME_VALIDATION_FAILED)

    (map-set artifact-records
      { item-id: id }
      (merge current-record { 
        item-name: name, 
        mass-measurement: weight, 
        source-location: location, 
        description-text: description, 
        classification-labels: labels 
      })
    )
    (ok true)
  )
)

;; Transfer custodianship to another address
(define-public (transfer-custodianship (id uint) (new-custodian principal))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (is-custodian id tx-sender) ERR_CUSTODIAN_UNAUTHORIZED)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_TOKEN_VERIFICATION_FAILED)
    (asserts! (is-valid-address new-custodian) ERR_ADDRESS_FORMAT_ERROR)

    (map-set artifact-records
      { item-id: id }
      (merge current-record { custodian-address: new-custodian })
    )

    (map-set view-permissions
      { item-id: id, accessor-address: new-custodian }
      {
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Administrative override for custodianship transfer
(define-public (admin-override-custodian (id uint) (new-custodian principal) (reason (string-ascii 64)))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender PRIMARY_ADMIN) ERR_CUSTODIAN_UNAUTHORIZED)
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (is-valid-address new-custodian) ERR_ADDRESS_FORMAT_ERROR)
    (asserts! (> (len reason) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len reason) u65) ERR_NAME_VALIDATION_FAILED)
    (asserts! (not (is-eq new-custodian (get custodian-address current-record))) ERR_TOKEN_VERIFICATION_FAILED)

    (map-set artifact-records
      { item-id: id }
      (merge current-record { custodian-address: new-custodian })
    )

    (map-set view-permissions
      { item-id: id, accessor-address: new-custodian }
      {
        can-view: true,
        granted-by: PRIMARY_ADMIN,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Grant view access to specific address
(define-public (grant-view-access (id uint) (viewer principal))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (is-custodian id tx-sender) ERR_CUSTODIAN_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_VERIFICATION_FAILED)

    (map-set view-permissions
      { item-id: id, accessor-address: viewer }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke view access from specific address
(define-public (revoke-view-access (id uint) (viewer principal))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
      (permission-record (unwrap! (map-get? view-permissions { item-id: id, accessor-address: viewer }) ERR_CUSTODIAN_UNAUTHORIZED))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (is-custodian id tx-sender) ERR_CUSTODIAN_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_VERIFICATION_FAILED)

    (map-delete view-permissions { item-id: id, accessor-address: viewer })
    (if (in-user-collection id viewer)
      (map-delete user-collections { user-address: viewer, item-id: id })
      true
    )
    (ok true)
  )
)

;; Add artifact to personal collection
(define-public (add-to-collection (id uint))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (has-view-access id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (not (in-user-collection id tx-sender)) ERR_COLLECTION_DUPLICATE)

    (map-insert user-collections
      { user-address: tx-sender, item-id: id }
      {
        added-at-block: block-height,
        updated-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Verify artifact data integrity
(define-public (verify-artifact-integrity (id uint))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
      (custodian-permission (map-get? view-permissions { item-id: id, accessor-address: (get custodian-address current-record) }))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (is-custodian id tx-sender) ERR_CUSTODIAN_UNAUTHORIZED)

    (asserts! (is-some custodian-permission) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (and (> (len (get item-name current-record)) u0) (< (len (get item-name current-record)) u65)) ERR_NAME_VALIDATION_FAILED)
    (asserts! (and (> (get mass-measurement current-record) u0) (< (get mass-measurement current-record) u1000000000)) ERR_WEIGHT_LIMIT_EXCEEDED)
    (asserts! (and (> (len (get source-location current-record)) u0) (< (len (get source-location current-record)) u33)) ERR_LOCATION_CODE_INVALID)
    (asserts! (and (> (len (get description-text current-record)) u0) (< (len (get description-text current-record)) u129)) ERR_NAME_VALIDATION_FAILED)
    (asserts! (validate-label-collection (get classification-labels current-record)) ERR_NAME_VALIDATION_FAILED)

    (ok true)
  )
)

;; Multi-step authentication for critical operations
(define-public (authenticate-operation (id uint) (code uint) (operation-name (string-ascii 32)))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
      (permission-record (unwrap! (map-get? view-permissions { item-id: id, accessor-address: tx-sender }) ERR_VIEW_PERMISSION_DENIED))
      (hash-value (+ id block-height (get mass-measurement current-record)))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (has-view-access id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (> (len operation-name) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len operation-name) u33) ERR_NAME_VALIDATION_FAILED)
    (asserts! (> code u0) ERR_TOKEN_VERIFICATION_FAILED)

    (asserts! (is-eq (mod hash-value u1000) (mod code u1000)) ERR_TOKEN_VERIFICATION_FAILED)

    (map-set view-permissions
      { item-id: id, accessor-address: tx-sender }
      (merge permission-record { granted-at-block: block-height })
    )

    (ok hash-value)
  )
)

;; Record audit trail for compliance
(define-public (record-audit-event (id uint) (event-type (string-ascii 32)) (event-details (string-ascii 96)))
  (let
    (
      (current-record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists id) ERR_ITEM_MISSING)
    (asserts! (has-view-access id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (> (len event-type) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len event-type) u33) ERR_NAME_VALIDATION_FAILED)
    (asserts! (> (len event-details) u0) ERR_NAME_VALIDATION_FAILED)
    (asserts! (< (len event-details) u97) ERR_NAME_VALIDATION_FAILED)

    (map-set view-permissions
      { item-id: id, accessor-address: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

