;; Retail Loss Prevention Security System

(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-invalid-severity (err u103))

(define-map security-devices
  { device-id: uint }
  {
    device-type: (string-ascii 50),
    location: (string-ascii 100),
    status: (string-ascii 20),
    last-maintenance: uint
  }
)

(define-map incidents
  { incident-id: uint }
  {
    device-id: uint,
    incident-type: (string-ascii 50),
    severity: (string-ascii 20),
    description: (string-ascii 200),
    timestamp: uint,
    resolved: bool,
    reported-by: principal
  }
)

(define-map incident-analytics
  { period: uint }
  {
    total-incidents: uint,
    high-severity-count: uint,
    resolved-count: uint
  }
)

(define-data-var device-counter uint u0)
(define-data-var incident-counter uint u0)

(define-public (register-security-device (device-type (string-ascii 50)) (location (string-ascii 100)))
  (let
    (
      (device-id (+ (var-get device-counter) u1))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set security-devices
      { device-id: device-id }
      {
        device-type: device-type,
        location: location,
        status: "active",
        last-maintenance: stacks-block-height
      }
    )
    (var-set device-counter device-id)
    (ok device-id)
  )
)

(define-public (report-incident (device-id uint) (incident-type (string-ascii 50)) (severity (string-ascii 20)) (description (string-ascii 200)))
  (let
    (
      (device-data (unwrap! (map-get? security-devices { device-id: device-id }) err-not-found))
      (incident-id (+ (var-get incident-counter) u1))
      (current-period stacks-block-height)
      (analytics-data (default-to { total-incidents: u0, high-severity-count: u0, resolved-count: u0 } (map-get? incident-analytics { period: current-period })))
      (is-high-severity (is-eq severity "high"))
    )
    (map-set incidents
      { incident-id: incident-id }
      {
        device-id: device-id,
        incident-type: incident-type,
        severity: severity,
        description: description,
        timestamp: stacks-block-height,
        resolved: false,
        reported-by: tx-sender
      }
    )
    (map-set incident-analytics
      { period: current-period }
      {
        total-incidents: (+ (get total-incidents analytics-data) u1),
        high-severity-count: (if is-high-severity (+ (get high-severity-count analytics-data) u1) (get high-severity-count analytics-data)),
        resolved-count: (get resolved-count analytics-data)
      }
    )
    (var-set incident-counter incident-id)
    (ok incident-id)
  )
)

(define-public (resolve-incident (incident-id uint))
  (let
    (
      (incident-data (unwrap! (map-get? incidents { incident-id: incident-id }) err-not-found))
      (current-period stacks-block-height)
      (analytics-data (default-to { total-incidents: u0, high-severity-count: u0, resolved-count: u0 } (map-get? incident-analytics { period: current-period })))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set incidents
      { incident-id: incident-id }
      (merge incident-data { resolved: true })
    )
    (map-set incident-analytics
      { period: current-period }
      (merge analytics-data { resolved-count: (+ (get resolved-count analytics-data) u1) })
    )
    (ok true)
  )
)

(define-public (update-device-status (device-id uint) (new-status (string-ascii 20)))
  (let
    (
      (device-data (unwrap! (map-get? security-devices { device-id: device-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set security-devices
      { device-id: device-id }
      (merge device-data { status: new-status, last-maintenance: stacks-block-height })
    )
    (ok true)
  )
)

(define-read-only (get-security-device (device-id uint))
  (map-get? security-devices { device-id: device-id })
)

(define-read-only (get-incident (incident-id uint))
  (map-get? incidents { incident-id: incident-id })
)

(define-read-only (get-analytics (period uint))
  (map-get? incident-analytics { period: period })
)

(define-read-only (get-device-count)
  (ok (var-get device-counter))
)

(define-read-only (get-incident-count)
  (ok (var-get incident-counter))
)


;; title: security-incident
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

