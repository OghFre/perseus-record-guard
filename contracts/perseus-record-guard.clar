;; Perseus Protocol
;; Access control mapping for record visibility
(define-map access-permissions
  { record-id: uint, viewer-principal: principal }
  { 
    has-access: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; Monitoring list for principal interests
(define-map watchlist-entries
  { watcher-principal: principal, record-id: uint }
  {
    added-at-block: uint,
    last-updated-block: uint
  }
)

;; Primary record storage structure
(define-map record-storage
  { record-id: uint }
  {
    record-name: (string-ascii 64),
    owner-principal: principal,
    quantity-amount: uint,
    created-at-block: uint,
    region-code: (string-ascii 32),
    supplementary-data: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)


;; Transaction failure codes
(define-constant ERROR_NOT_FOUND (err u301))
(define-constant ERROR_ALREADY_EXISTS (err u302))
(define-constant ERROR_INVALID_IDENTIFIER (err u303))
(define-constant ERROR_INVALID_QUANTITY (err u304))
(define-constant ERROR_UNAUTHORIZED_OWNER (err u305))
(define-constant ERROR_MALFORMED_REGION (err u306))
(define-constant ERROR_ACTION_DENIED (err u307))
(define-constant ERROR_ACCESS_DENIED (err u308))
(define-constant ERROR_INVALID_PROOF (err u309))
(define-constant ERROR_INVALID_PRINCIPAL (err u310))
(define-constant ERROR_ALREADY_MONITORED (err u311))
(define-constant ERROR_NOT_MONITORED (err u312))

;; Global administrative principal
(define-constant PROTOCOL_ADMINISTRATOR tx-sender)

;; Total record counter
(define-data-var total-records uint u0)

;; Modify existing record properties
(define-public (modify-record (record-id uint) (name (string-ascii 64)) (quantity uint) 
                                    (region (string-ascii 32)) (metadata (string-ascii 128)) 
                                    (tags (list 10 (string-ascii 32))))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal current-record) tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (> (len name) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len name) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (> quantity u0) ERROR_INVALID_QUANTITY)
    (asserts! (< quantity u1000000000) ERROR_INVALID_QUANTITY)
    (asserts! (> (len region) u0) ERROR_MALFORMED_REGION)
    (asserts! (< (len region) u33) ERROR_MALFORMED_REGION)
    (asserts! (> (len metadata) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len metadata) u129) ERROR_INVALID_IDENTIFIER)
    (asserts! (is-valid-tag-collection tags) ERROR_INVALID_IDENTIFIER)

    (map-set record-storage
      { record-id: record-id }
      (merge current-record { 
        record-name: name, 
        quantity-amount: quantity, 
        region-code: region, 
        supplementary-data: metadata, 
        tag-collection: tags 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to new principal
(define-public (transfer-ownership (record-id uint) (recipient principal))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (not (is-eq recipient tx-sender)) ERROR_INVALID_PROOF)
    (asserts! (is-valid-principal recipient) ERROR_INVALID_PRINCIPAL)

    (map-set record-storage
      { record-id: record-id }
      (merge current-record { owner-principal: recipient })
    )

    (map-set access-permissions
      { record-id: record-id, viewer-principal: recipient }
      {
        has-access: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Administrative ownership override
(define-public (admin-transfer-ownership (record-id uint) (recipient principal) (justification (string-ascii 64)))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMINISTRATOR) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (is-valid-principal recipient) ERROR_INVALID_PRINCIPAL)
    (asserts! (> (len justification) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len justification) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (not (is-eq recipient (get owner-principal current-record))) ERROR_INVALID_PROOF)

    (map-set record-storage
      { record-id: record-id }
      (merge current-record { owner-principal: recipient })
    )

    (map-set access-permissions
      { record-id: record-id, viewer-principal: recipient }
      {
        has-access: true,
        granted-by: PROTOCOL_ADMINISTRATOR,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Grant viewing access to principal
(define-public (authorize-viewer (record-id uint) (viewer principal))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (not (is-eq viewer tx-sender)) ERROR_INVALID_PROOF)

    (map-set access-permissions
      { record-id: record-id, viewer-principal: viewer }
      { 
        has-access: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke viewing access from principal
(define-public (revoke-viewer (record-id uint) (viewer principal))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
      (current-access (unwrap! (map-get? access-permissions { record-id: record-id, viewer-principal: viewer }) ERROR_UNAUTHORIZED_OWNER))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (not (is-eq viewer tx-sender)) ERROR_INVALID_PROOF)

    (map-delete access-permissions { record-id: record-id, viewer-principal: viewer })
    (if (is-being-monitored record-id viewer)
      (map-delete watchlist-entries { watcher-principal: viewer, record-id: record-id })
      true
    )
    (ok true)
  )
)

;; Add record to monitoring watchlist
(define-public (monitor-record (record-id uint))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (has-view-permission record-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-being-monitored record-id tx-sender)) ERROR_ALREADY_MONITORED)

    (map-insert watchlist-entries
      { watcher-principal: tx-sender, record-id: record-id }
      {
        added-at-block: block-height,
        last-updated-block: block-height
      }
    )
    (ok true)
  )
)

;; Perform comprehensive record validation
(define-public (verify-record-state (record-id uint))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
      (owner-access (map-get? access-permissions { record-id: record-id, viewer-principal: (get owner-principal current-record) }))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)

    (asserts! (is-some owner-access) ERROR_ACCESS_DENIED)
    (asserts! (and (> (len (get record-name current-record)) u0) (< (len (get record-name current-record)) u65)) ERROR_INVALID_IDENTIFIER)
    (asserts! (and (> (get quantity-amount current-record) u0) (< (get quantity-amount current-record) u1000000000)) ERROR_INVALID_QUANTITY)
    (asserts! (and (> (len (get region-code current-record)) u0) (< (len (get region-code current-record)) u33)) ERROR_MALFORMED_REGION)
    (asserts! (and (> (len (get supplementary-data current-record)) u0) (< (len (get supplementary-data current-record)) u129)) ERROR_INVALID_IDENTIFIER)
    (asserts! (is-valid-tag-collection (get tag-collection current-record)) ERROR_INVALID_IDENTIFIER)

    (ok true)
  )
)


;; Verify if a tag meets structural requirements
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate entire tag collection
(define-private (is-valid-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

;; Check principal address validity
(define-private (is-valid-principal (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Determine if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? record-storage { record-id: record-id }))
)

;; Confirm ownership of record
(define-private (is-record-owner (record-id uint) (addr principal))
  (match (map-get? record-storage { record-id: record-id })
    record-data (is-eq (get owner-principal record-data) addr)
    false
  )
)

;; Verify viewing permissions
(define-private (has-view-permission (record-id uint) (addr principal))
  (match (map-get? access-permissions { record-id: record-id, viewer-principal: addr })
    access-data (get has-access access-data)
    false
  )
)

;; Check if record is being monitored by principal
(define-private (is-being-monitored (record-id uint) (addr principal))
  (is-some (map-get? watchlist-entries { watcher-principal: addr, record-id: record-id }))
)

;; Create new record entry
(define-public (create-record (name (string-ascii 64)) (quantity uint) (region (string-ascii 32)) 
                                    (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get total-records) u1))
    )
    (asserts! (> (len name) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len name) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (> quantity u0) ERROR_INVALID_QUANTITY)
    (asserts! (< quantity u1000000000) ERROR_INVALID_QUANTITY)
    (asserts! (> (len region) u0) ERROR_MALFORMED_REGION)
    (asserts! (< (len region) u33) ERROR_MALFORMED_REGION)
    (asserts! (> (len metadata) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len metadata) u129) ERROR_INVALID_IDENTIFIER)
    (asserts! (is-valid-tag-collection tags) ERROR_INVALID_IDENTIFIER)

    (map-insert record-storage
      { record-id: next-record-id }
      {
        record-name: name,
        owner-principal: tx-sender,
        quantity-amount: quantity,
        created-at-block: block-height,
        region-code: region,
        supplementary-data: metadata,
        tag-collection: tags
      }
    )

    (map-insert access-permissions
      { record-id: next-record-id, viewer-principal: tx-sender }
      { 
        has-access: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (var-set total-records next-record-id)
    (ok next-record-id)
  )
)

;; Execute authenticated verification process
(define-public (perform-auth-check (record-id uint) (proof-token uint) (action-name (string-ascii 32)))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
      (current-access (unwrap! (map-get? access-permissions { record-id: record-id, viewer-principal: tx-sender }) ERROR_ACCESS_DENIED))
      (computed-hash (+ record-id block-height (get quantity-amount current-record)))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (has-view-permission record-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len action-name) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len action-name) u33) ERROR_INVALID_IDENTIFIER)
    (asserts! (> proof-token u0) ERROR_INVALID_PROOF)

    (asserts! (is-eq (mod computed-hash u1000) (mod proof-token u1000)) ERROR_INVALID_PROOF)

    (map-set access-permissions
      { record-id: record-id, viewer-principal: tx-sender }
      (merge current-access { granted-at-block: block-height })
    )

    (ok computed-hash)
  )
)

;; Generate audit log entry
(define-public (log-audit-event (record-id uint) (event-category (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERROR_NOT_FOUND)
    (asserts! (has-view-permission record-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len event-category) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len event-category) u33) ERROR_INVALID_IDENTIFIER)
    (asserts! (> (len event-description) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len event-description) u97) ERROR_INVALID_IDENTIFIER)

    (map-set access-permissions
      { record-id: record-id, viewer-principal: tx-sender }
      { 
        has-access: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

