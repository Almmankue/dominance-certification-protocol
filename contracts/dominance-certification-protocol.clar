;; dominance-certification-protocol


;; ========================================
;; CONSTANT DEFINITIONS - ERROR CODES
;; ========================================

(define-constant ERROR_POSSESSION_NOT_FOUND (err u301))
(define-constant ERROR_POSSESSION_ALREADY_REGISTERED (err u302))
(define-constant ERROR_INVALID_DESCRIPTOR (err u303))
(define-constant ERROR_INVALID_ARGUMENTS (err u304))
(define-constant ERROR_NOT_AUTHORIZED (err u305))
(define-constant ERROR_INVALID_LOCATION (err u306))
(define-constant ERROR_FORBIDDEN_ACTION (err u307))
(define-constant ERROR_ACCESS_RESTRICTED (err u308))
(define-constant ERROR_INVALID_VERIFICATION_CODE (err u309))
(define-constant ERROR_INVALID_ADDRESS (err u310))
(define-constant ERROR_MONITOR_ALREADY_SET (err u311))
(define-constant ERROR_MONITOR_NOT_FOUND (err u312))

;; ========================================
;; CONSTANT DEFINITIONS - SYSTEM
;; ========================================

;; Administrative principal with elevated privileges
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; ========================================
;; MAP DEFINITIONS
;; ========================================

;; Stores complete possession metadata records
(define-map possession-ledger
  { possession-identifier: uint }
  {
    descriptor-label: (string-ascii 64),
    ownership-principal: principal,
    quantity-metric: uint,
    registration-block: uint,
    geographic-label: (string-ascii 32),
    supplementary-data: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

;; Controls viewing privileges for possessions
(define-map access-control-list
  { possession-identifier: uint, requester-principal: principal }
  { 
    has-access: bool,
    grantor-principal: principal,
    granted-at-block: uint
  }
)

;; Maintains user monitoring preferences
(define-map monitoring-preferences
  { monitoring-principal: principal, monitored-possession: uint }
  {
    preference-established: uint,
    preference-modified: uint
  }
)

;; ========================================
;; DATA VARIABLE DECLARATIONS
;; ========================================

;; Tracks cumulative number of registered possessions
(define-data-var possession-count uint u0)

;; ========================================
;; PUBLIC FUNCTION DEFINITIONS - POSSESSION MANAGEMENT
;; ========================================

;; Registers new possession with complete validation
(define-public (register-new-possession (descriptor (string-ascii 64)) (quantity uint) (location (string-ascii 32)) 
                                        (supplementary (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-possession-id (+ (var-get possession-count) u1))
    )
    (asserts! (> (len descriptor) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len descriptor) u65) ERROR_INVALID_DESCRIPTOR)
    (asserts! (> (len supplementary) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len supplementary) u129) ERROR_INVALID_DESCRIPTOR)
    (asserts! (> quantity u0) ERROR_INVALID_ARGUMENTS)
    (asserts! (< quantity u1000000000) ERROR_INVALID_ARGUMENTS)
    (asserts! (> (len location) u0) ERROR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERROR_INVALID_LOCATION)
    (asserts! (validate-category-collection categories) ERROR_INVALID_DESCRIPTOR)

    (map-insert possession-ledger
      { possession-identifier: next-possession-id }
      {
        descriptor-label: descriptor,
        ownership-principal: tx-sender,
        quantity-metric: quantity,
        registration-block: block-height,
        geographic-label: location,
        supplementary-data: supplementary,
        category-labels: categories
      }
    )

    (map-insert access-control-list
      { possession-identifier: next-possession-id, requester-principal: tx-sender }
      { 
        has-access: true,
        grantor-principal: tx-sender,
        granted-at-block: block-height
      }
    )

    (var-set possession-count next-possession-id)
    (ok next-possession-id)
  )
)

;; Modifies existing possession metadata
(define-public (modify-possession-details (possession-identifier uint) (new-descriptor (string-ascii 64)) (new-quantity uint) 
                                          (new-location (string-ascii 32)) (new-supplementary (string-ascii 128)) 
                                          (new-categories (list 10 (string-ascii 32))))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (is-eq (get ownership-principal possession-record) tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (> (len new-descriptor) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len new-descriptor) u65) ERROR_INVALID_DESCRIPTOR)
    (asserts! (> (len new-supplementary) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len new-supplementary) u129) ERROR_INVALID_DESCRIPTOR)
    (asserts! (> new-quantity u0) ERROR_INVALID_ARGUMENTS)
    (asserts! (< new-quantity u1000000000) ERROR_INVALID_ARGUMENTS)
    (asserts! (> (len new-location) u0) ERROR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERROR_INVALID_LOCATION)
    (asserts! (validate-category-collection new-categories) ERROR_INVALID_DESCRIPTOR)

    (map-set possession-ledger
      { possession-identifier: possession-identifier }
      (merge possession-record { 
        descriptor-label: new-descriptor, 
        quantity-metric: new-quantity, 
        geographic-label: new-location, 
        supplementary-data: new-supplementary, 
        category-labels: new-categories 
      })
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTION DEFINITIONS - OWNERSHIP CONTROL
;; ========================================

;; Transfers possession ownership to new principal
(define-public (transfer-possession-ownership (possession-identifier uint) (new-owner-principal principal))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (verify-ownership-match possession-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner-principal tx-sender)) ERROR_INVALID_VERIFICATION_CODE)
    (asserts! (validate-principal-address new-owner-principal) ERROR_INVALID_ADDRESS)

    (map-set possession-ledger
      { possession-identifier: possession-identifier }
      (merge possession-record { ownership-principal: new-owner-principal })
    )

    (map-set access-control-list
      { possession-identifier: possession-identifier, requester-principal: new-owner-principal }
      {
        has-access: true,
        grantor-principal: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Administrative override for emergency ownership transfer
(define-public (admin-override-ownership (possession-identifier uint) (new-owner-principal principal) (override-reason (string-ascii 64)))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERROR_NOT_AUTHORIZED)
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (validate-principal-address new-owner-principal) ERROR_INVALID_ADDRESS)
    (asserts! (> (len override-reason) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len override-reason) u65) ERROR_INVALID_DESCRIPTOR)
    (asserts! (not (is-eq new-owner-principal (get ownership-principal possession-record))) ERROR_INVALID_VERIFICATION_CODE)

    (map-set possession-ledger
      { possession-identifier: possession-identifier }
      (merge possession-record { ownership-principal: new-owner-principal })
    )

    (map-set access-control-list
      { possession-identifier: possession-identifier, requester-principal: new-owner-principal }
      {
        has-access: true,
        grantor-principal: SYSTEM_ADMINISTRATOR,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTION DEFINITIONS - ACCESS MANAGEMENT
;; ========================================

;; Grants viewing access to specified principal
(define-public (grant-viewing-access (possession-identifier uint) (requester-principal principal))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (verify-ownership-match possession-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requester-principal tx-sender)) ERROR_INVALID_VERIFICATION_CODE)

    (map-set access-control-list
      { possession-identifier: possession-identifier, requester-principal: requester-principal }
      { 
        has-access: true,
        grantor-principal: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revokes viewing access from specified principal
(define-public (revoke-viewing-access (possession-identifier uint) (requester-principal principal))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-list { possession-identifier: possession-identifier, requester-principal: requester-principal }) ERROR_NOT_AUTHORIZED))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (verify-ownership-match possession-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requester-principal tx-sender)) ERROR_INVALID_VERIFICATION_CODE)

    (map-delete access-control-list { possession-identifier: possession-identifier, requester-principal: requester-principal })

    (if (is-being-monitored possession-identifier requester-principal)
      (map-delete monitoring-preferences { monitoring-principal: requester-principal, monitored-possession: possession-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTION DEFINITIONS - VERIFICATION
;; ========================================

;; Executes multi-step verification process
(define-public (verify-with-authentication (possession-identifier uint) (verification-code uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-list { possession-identifier: possession-identifier, requester-principal: tx-sender }) ERROR_ACCESS_RESTRICTED))
      (hash-computation (+ possession-identifier block-height (get quantity-metric possession-record)))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (check-viewing-privilege possession-identifier tx-sender) ERROR_ACCESS_RESTRICTED)
    (asserts! (> (len operation-descriptor) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len operation-descriptor) u33) ERROR_INVALID_DESCRIPTOR)
    (asserts! (> verification-code u0) ERROR_INVALID_VERIFICATION_CODE)
    (asserts! (is-eq (mod hash-computation u1000) (mod verification-code u1000)) ERROR_INVALID_VERIFICATION_CODE)

    (map-set access-control-list
      { possession-identifier: possession-identifier, requester-principal: tx-sender }
      (merge access-record { granted-at-block: block-height })
    )

    (ok hash-computation)
  )
)

;; Validates possession record integrity
(define-public (validate-possession-integrity (possession-identifier uint))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
      (owner-access (map-get? access-control-list { possession-identifier: possession-identifier, requester-principal: (get ownership-principal possession-record) }))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (verify-ownership-match possession-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (is-some owner-access) ERROR_ACCESS_RESTRICTED)
    (asserts! (and (> (len (get descriptor-label possession-record)) u0) (< (len (get descriptor-label possession-record)) u65)) ERROR_INVALID_DESCRIPTOR)
    (asserts! (and (> (get quantity-metric possession-record) u0) (< (get quantity-metric possession-record) u1000000000)) ERROR_INVALID_ARGUMENTS)
    (asserts! (and (> (len (get geographic-label possession-record)) u0) (< (len (get geographic-label possession-record)) u33)) ERROR_INVALID_LOCATION)
    (asserts! (and (> (len (get supplementary-data possession-record)) u0) (< (len (get supplementary-data possession-record)) u129)) ERROR_INVALID_DESCRIPTOR)
    (asserts! (validate-category-collection (get category-labels possession-record)) ERROR_INVALID_DESCRIPTOR)

    (ok true)
  )
)


;; ========================================
;; HELPER FUNCTION DEFINITIONS - PRIVATE
;; ========================================

;; Validates individual category label format
(define-private (validate-single-category (category-item (string-ascii 32)))
  (and 
    (> (len category-item) u0)
    (< (len category-item) u33)
  )
)

;; Ensures all category labels meet requirements
(define-private (validate-category-collection (categories (list 10 (string-ascii 32))))
  (and
    (> (len categories) u0)
    (<= (len categories) u10)
    (is-eq (len (filter validate-single-category categories)) (len categories))
  )
)

;; Verifies possession record existence in ledger
(define-private (possession-exists-check (possession-identifier uint))
  (is-some (map-get? possession-ledger { possession-identifier: possession-identifier }))
)

;; Confirms principal owns specified possession
(define-private (verify-ownership-match (possession-identifier uint) (principal-check principal))
  (match (map-get? possession-ledger { possession-identifier: possession-identifier })
    possession-record (is-eq (get ownership-principal possession-record) principal-check)
    false
  )
)

;; Ensures principal address is valid non-zero
(define-private (validate-principal-address (target-principal principal))
  (not (is-eq target-principal 'ST000000000000000000002AMW42H))
)

;; Checks if principal has viewing privileges
(define-private (check-viewing-privilege (possession-identifier uint) (requester-principal principal))
  (match (map-get? access-control-list { possession-identifier: possession-identifier, requester-principal: requester-principal })
    access-record (get has-access access-record)
    false
  )
)

;; Determines if possession is being monitored
(define-private (is-being-monitored (possession-identifier uint) (monitoring-principal principal))
  (is-some (map-get? monitoring-preferences { monitoring-principal: monitoring-principal, monitored-possession: possession-identifier }))
)

;; ========================================
;; READ-ONLY FUNCTION DEFINITIONS
;; ========================================

;; Returns viewing privilege status for requester
(define-read-only (retrieve-access-status (possession-identifier uint) (requester-principal principal))
  (ok (check-viewing-privilege possession-identifier requester-principal))
)

;; ========================================
;; PUBLIC FUNCTION DEFINITIONS - AUDIT
;; ========================================

;; Creates interaction audit record
(define-public (record-interaction-audit (possession-identifier uint) (activity-type (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (possession-record (unwrap! (map-get? possession-ledger { possession-identifier: possession-identifier }) ERROR_POSSESSION_NOT_FOUND))
    )
    (asserts! (possession-exists-check possession-identifier) ERROR_POSSESSION_NOT_FOUND)
    (asserts! (check-viewing-privilege possession-identifier tx-sender) ERROR_ACCESS_RESTRICTED)
    (asserts! (> (len activity-type) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len activity-type) u33) ERROR_INVALID_DESCRIPTOR)
    (asserts! (> (len activity-details) u0) ERROR_INVALID_DESCRIPTOR)
    (asserts! (< (len activity-details) u97) ERROR_INVALID_DESCRIPTOR)

    (map-set access-control-list
      { possession-identifier: possession-identifier, requester-principal: tx-sender }
      { 
        has-access: true,
        grantor-principal: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

