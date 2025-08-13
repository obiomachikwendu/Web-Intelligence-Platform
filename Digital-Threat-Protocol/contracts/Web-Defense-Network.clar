;; Decentralized Web Security Reputation System (DWSRS)
;; 
;; A blockchain-based collaborative security assessment platform that incentivizes
;; community-driven threat detection and domain security verification through
;; reputation scoring, collateral staking, and consensus-based validation mechanisms.
;; The system maintains a decentralized registry of trusted domains and threat intelligence.

;; ERROR CODE DEFINITIONS

(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-DOMAIN-ALREADY-EXISTS (err u101))
(define-constant ERR-DOMAIN-NOT-FOUND (err u102))
(define-constant ERR-SYSTEM-MAINTENANCE-MODE (err u103))
(define-constant ERR-INSUFFICIENT-BALANCE (err u104))
(define-constant ERR-COOLDOWN-PERIOD-ACTIVE (err u105))
(define-constant ERR-SUBMISSION-RATE-EXCEEDED (err u106))
(define-constant ERR-INVALID-TIMESTAMP (err u107))
(define-constant ERR-INVALID-URL-FORMAT (err u400))
(define-constant ERR-INVALID-CERTIFICATE-HASH (err u401))
(define-constant ERR-MALFORMED-EVIDENCE (err u402))
(define-constant ERR-THREAT-LEVEL-OUT-OF-RANGE (err u403))
(define-constant ERR-INVALID-SECURITY-RATING (err u404))
(define-constant ERR-FORBIDDEN-ADMIN-ADDRESS (err u405))
(define-constant ERR-PARAMETER-OUT-OF-BOUNDS (err u406))

;; SYSTEM CONFIGURATION CONSTANTS

;; Time and frequency constraints
(define-constant report-cooldown-seconds u86400)
(define-constant audit-interval-default u2592000) ;; 30 days

;; Financial requirements
(define-constant base-collateral-amount u1000000)
(define-constant min-reputation-threshold u50)

;; Content validation limits
(define-constant max-evidence-length u500)
(define-constant min-domain-length u3)
(define-constant max-domain-length u255)
(define-constant min-cert-hash-length u5)
(define-constant max-cert-hash-length u50)
(define-constant min-evidence-length u10)

;; Scoring boundaries
(define-constant min-threat-level u1)
(define-constant max-threat-level u100)
(define-constant min-security-score u1)
(define-constant max-security-score u10)

;; Parameter validation ranges
(define-constant min-registration-cost u10)
(define-constant max-registration-cost u100000)
(define-constant min-consensus-votes u1)
(define-constant max-consensus-votes u100)

;; Reputation adjustments
(define-constant threat-confirmed-bonus u15)
(define-constant false-report-penalty u3)
(define-constant report-submission-reward u5)

;; GOVERNANCE STATE VARIABLES

(define-data-var contract-administrator principal tx-sender)
(define-data-var domain-registration-fee uint u100)
(define-data-var consensus-votes-required uint u5)
(define-data-var stake-multiplier uint u1)
(define-data-var system-suspended bool false)

;; INPUT VALIDATION FUNCTIONS

(define-private (is-valid-domain-url (domain-url (string-ascii 255)))
    (let ((url-length (len domain-url)))
        (and
            (>= url-length min-domain-length)
            (<= url-length max-domain-length)
            (is-none (index-of domain-url "."))
            (is-none (index-of domain-url "/"))
            (is-none (index-of domain-url " ")))))

(define-private (is-valid-certificate-hash (cert-hash (string-ascii 50)))
    (let ((hash-length (len cert-hash)))
        (and
            (>= hash-length min-cert-hash-length)
            (<= hash-length max-cert-hash-length)
            (is-none (index-of cert-hash "<"))
            (is-none (index-of cert-hash ">")))))

(define-private (is-valid-evidence-content (evidence (string-ascii 500)))
    (let ((content-length (len evidence)))
        (and
            (>= content-length min-evidence-length)
            (<= content-length max-evidence-length)
            (is-none (index-of evidence "<"))
            (is-none (index-of evidence ">")))))

(define-private (is-valid-threat-level (level uint))
    (and (>= level min-threat-level) (<= level max-threat-level)))

(define-private (is-valid-security-rating (rating uint))
    (and (>= rating min-security-score) (<= rating max-security-score)))

(define-private (is-valid-registration-cost (cost uint))
    (and (>= cost min-registration-cost) (<= cost max-registration-cost)))

(define-private (is-valid-consensus-requirement (votes uint))
    (and (>= votes min-consensus-votes) (<= votes max-consensus-votes)))

;; DATA STORAGE MAPS

(define-map domain-security-registry
    {domain-url: (string-ascii 255)}
    {
        owner-address: principal,
        trust-classification: (string-ascii 30),
        registration-timestamp: uint,
        risk-score: uint,
        incident-count: uint,
        collateral-locked: uint,
        last-verification: uint,
        certificate-hash: (string-ascii 50)
    })

(define-map threat-intelligence-reports
    {target-domain: (string-ascii 255)}
    {
        reporter-address: principal,
        submission-timestamp: uint,
        evidence-description: (string-ascii 500),
        verification-status: (string-ascii 30),
        threat-severity: uint,
        impact-assessment: uint
    })

(define-map analyst-activity-records
    {analyst-address: principal, monitored-domain: (string-ascii 255)}
    {
        reports-submitted: uint,
        last-submission: uint,
        reputation-score: uint,
        staked-collateral: uint,
        verified-reports: uint
    })

(define-map domain-audit-history
    {domain-url: (string-ascii 255)}
    {
        audit-frequency: uint,
        last-audit-timestamp: uint,
        assigned-auditor: principal,
        security-evaluation: uint,
        compliance-status: (string-ascii 50)
    })

(define-map verified-analyst-credentials
    {analyst-address: principal}
    {
        staked-balance: uint,
        completed-assessments: uint,
        accuracy-percentage: uint,
        last-activity: uint,
        authorization-status: (string-ascii 30)
    })

;; SYSTEM STATUS AND CONFIGURATION QUERIES

(define-read-only (get-domain-security-profile (domain-url (string-ascii 255)))
    (match (map-get? domain-security-registry {domain-url: domain-url})
        profile (ok profile)
        ERR-DOMAIN-NOT-FOUND))

(define-read-only (has-active-threat-reports (domain-url (string-ascii 255)))
    (is-some (map-get? threat-intelligence-reports {target-domain: domain-url})))

(define-read-only (get-analyst-reputation (analyst-address principal))
    (match (map-get? analyst-activity-records {analyst-address: analyst-address, monitored-domain: ""})
        record (get reputation-score record)
        u0))

(define-read-only (get-domain-risk-score (domain-url (string-ascii 255)))
    (match (map-get? domain-security-registry {domain-url: domain-url})
        profile (get risk-score profile)
        u0))

(define-read-only (is-system-operational)
    (not (var-get system-suspended)))

(define-read-only (get-contract-administrator)
    (var-get contract-administrator))

(define-read-only (get-current-stake-multiplier)
    (var-get stake-multiplier))

(define-read-only (get-system-configuration)
    (ok {
        registration-fee: (var-get domain-registration-fee),
        consensus-required: (var-get consensus-votes-required),
        stake-multiplier: (var-get stake-multiplier),
        system-suspended: (var-get system-suspended),
        base-collateral: base-collateral-amount,
        min-reputation: min-reputation-threshold
    }))

;; DOMAIN REGISTRATION FUNCTIONALITY

(define-public (register-domain-for-monitoring 
    (domain-url (string-ascii 255))
    (ssl-certificate-hash (string-ascii 50)))
    (let (
        (current-timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
        (required-collateral (* base-collateral-amount (var-get stake-multiplier))))
        
        ;; Input validation
        (asserts! (is-valid-domain-url domain-url) ERR-INVALID-URL-FORMAT)
        (asserts! (is-valid-certificate-hash ssl-certificate-hash) ERR-INVALID-CERTIFICATE-HASH)
        (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (>= (stx-get-balance tx-sender) required-collateral) ERR-INSUFFICIENT-BALANCE)
        (asserts! (is-system-operational) ERR-SYSTEM-MAINTENANCE-MODE)
        
        ;; Check for existing registration
        (match (map-get? domain-security-registry {domain-url: domain-url})
            existing-profile ERR-DOMAIN-ALREADY-EXISTS
            (begin
                ;; Transfer collateral to contract
                (try! (stx-transfer? required-collateral tx-sender (as-contract tx-sender)))
                
                ;; Create domain security profile
                (map-set domain-security-registry
                    {domain-url: domain-url}
                    {
                        owner-address: tx-sender,
                        trust-classification: "verified-secure",
                        registration-timestamp: current-timestamp,
                        risk-score: u0,
                        incident-count: u0,
                        collateral-locked: required-collateral,
                        last-verification: current-timestamp,
                        certificate-hash: ssl-certificate-hash
                    })
                (ok true)))))

;; THREAT REPORTING SYSTEM

(define-public (submit-threat-intelligence-report 
    (target-domain (string-ascii 255)) 
    (evidence-description (string-ascii 500))
    (threat-severity-level uint))
    (let (
        (current-timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
        (reporter-metrics (default-to 
            {reports-submitted: u0, last-submission: u0, reputation-score: u0, staked-collateral: u0, verified-reports: u0}
            (map-get? analyst-activity-records {analyst-address: tx-sender, monitored-domain: target-domain}))))
        
        ;; Comprehensive validation
        (asserts! (is-valid-domain-url target-domain) ERR-INVALID-URL-FORMAT)
        (asserts! (is-valid-evidence-content evidence-description) ERR-MALFORMED-EVIDENCE)
        (asserts! (is-valid-threat-level threat-severity-level) ERR-THREAT-LEVEL-OUT-OF-RANGE)
        (asserts! (is-system-operational) ERR-SYSTEM-MAINTENANCE-MODE)
        (asserts! (>= (get reputation-score reporter-metrics) min-reputation-threshold) ERR-INSUFFICIENT-BALANCE)
        (asserts! (> (- current-timestamp (get last-submission reporter-metrics)) report-cooldown-seconds) ERR-COOLDOWN-PERIOD-ACTIVE)
        
        ;; Create threat intelligence record
        (map-set threat-intelligence-reports
            {target-domain: target-domain}
            {
                reporter-address: tx-sender,
                submission-timestamp: current-timestamp,
                evidence-description: evidence-description,
                verification-status: "pending-review",
                threat-severity: threat-severity-level,
                impact-assessment: u1
            })
        
        ;; Update reporter metrics
        (map-set analyst-activity-records
            {analyst-address: tx-sender, monitored-domain: target-domain}
            {
                reports-submitted: (+ (get reports-submitted reporter-metrics) u1),
                last-submission: current-timestamp,
                reputation-score: (+ (get reputation-score reporter-metrics) report-submission-reward),
                staked-collateral: (get staked-collateral reporter-metrics),
                verified-reports: (get verified-reports reporter-metrics)
            })
        (ok true)))

;; RISK ASSESSMENT UTILITIES

(define-private (update-domain-risk-assessment (domain-url (string-ascii 255)) (risk-delta int))
    (begin 
        (asserts! (is-valid-domain-url domain-url) ERR-INVALID-URL-FORMAT)
        (match (map-get? domain-security-registry {domain-url: domain-url})
            profile 
                (begin
                    (map-set domain-security-registry
                        {domain-url: domain-url}
                        (merge profile {
                            risk-score: (+ (get risk-score profile) 
                                (if (> risk-delta 0) 
                                    (to-uint risk-delta)
                                    u0)),
                            incident-count: (+ (get incident-count profile) u1)
                        }))
                    (ok true))
            ERR-DOMAIN-NOT-FOUND)))

;; CONSENSUS VERIFICATION SYSTEM

(define-public (verify-threat-report-consensus 
    (target-domain (string-ascii 255))
    (verification-outcome bool))
    (let (
        (current-timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
        (verifier-credentials (unwrap! (map-get? verified-analyst-credentials {analyst-address: tx-sender}) ERR-UNAUTHORIZED-ACCESS)))
        
        (asserts! (is-valid-domain-url target-domain) ERR-INVALID-URL-FORMAT)
        (asserts! (>= (get staked-balance verifier-credentials) base-collateral-amount) ERR-INSUFFICIENT-BALANCE)
        (asserts! (is-system-operational) ERR-SYSTEM-MAINTENANCE-MODE)
        
        ;; Update verifier activity
        (map-set verified-analyst-credentials
            {analyst-address: tx-sender}
            (merge verifier-credentials {
                completed-assessments: (+ (get completed-assessments verifier-credentials) u1),
                last-activity: current-timestamp
            }))
            
        ;; Apply risk adjustment based on consensus
        (if verification-outcome
            (update-domain-risk-assessment target-domain threat-confirmed-bonus)
            (update-domain-risk-assessment target-domain (- false-report-penalty)))))

;; ANALYST CREDENTIAL MANAGEMENT

(define-public (register-as-security-analyst (initial-stake uint))
    (let (
        (current-timestamp (unwrap-panic (get-block-info? time (- block-height u1)))))
        
        (asserts! (>= initial-stake base-collateral-amount) ERR-INSUFFICIENT-BALANCE)
        (asserts! (>= (stx-get-balance tx-sender) initial-stake) ERR-INSUFFICIENT-BALANCE)
        (asserts! (is-system-operational) ERR-SYSTEM-MAINTENANCE-MODE)
        
        ;; Transfer stake to contract
        (try! (stx-transfer? initial-stake tx-sender (as-contract tx-sender)))
        
        ;; Initialize analyst credentials
        (map-set verified-analyst-credentials
            {analyst-address: tx-sender}
            {
                staked-balance: initial-stake,
                completed-assessments: u0,
                accuracy-percentage: u100,
                last-activity: current-timestamp,
                authorization-status: "active-verified"
            })
        (ok true)))

;; ADMINISTRATIVE CONTROLS

(define-public (update-stake-multiplier (new-multiplier uint))
    (begin
        (asserts! (is-valid-security-rating new-multiplier) ERR-INVALID-SECURITY-RATING)
        (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED-ACCESS)
        (var-set stake-multiplier new-multiplier)
        (ok true)))

(define-public (toggle-system-maintenance (suspend-system bool))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED-ACCESS)
        (var-set system-suspended suspend-system)
        (ok true)))

(define-public (transfer-administration (new-admin principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (not (is-eq new-admin 'SP000000000000000000002Q6VF78)) ERR-FORBIDDEN-ADMIN-ADDRESS)
        (var-set contract-administrator new-admin)
        (ok true)))

(define-public (reset-system-defaults (new-admin principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (not (is-eq new-admin 'SP000000000000000000002Q6VF78)) ERR-FORBIDDEN-ADMIN-ADDRESS)
        (var-set contract-administrator new-admin)
        (var-set stake-multiplier u1)
        (var-set system-suspended false)
        (ok true)))

(define-public (configure-economic-parameters (new-registration-fee uint) (new-consensus-votes uint))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (is-valid-registration-cost new-registration-fee) ERR-PARAMETER-OUT-OF-BOUNDS)
        (asserts! (is-valid-consensus-requirement new-consensus-votes) ERR-PARAMETER-OUT-OF-BOUNDS)
        (var-set domain-registration-fee new-registration-fee)
        (var-set consensus-votes-required new-consensus-votes)
        (ok true)))

;; ANALYTICS AND REPORTING

(define-read-only (generate-domain-threat-report (domain-url (string-ascii 255)))
    (match (map-get? domain-security-registry {domain-url: domain-url})
        profile (ok {
            trust-level: (get trust-classification profile),
            risk-assessment: (get risk-score profile),
            incident-history: (get incident-count profile),
            last-verification: (get last-verification profile),
            locked-collateral: (get collateral-locked profile),
            domain-owner: (get owner-address profile),
            has-active-threats: (has-active-threat-reports domain-url),
            certificate-fingerprint: (get certificate-hash profile)
        })
        ERR-DOMAIN-NOT-FOUND))

(define-read-only (get-analyst-performance-metrics (analyst-address principal))
    (match (map-get? verified-analyst-credentials {analyst-address: analyst-address})
        credentials (ok {
            total-assessments: (get completed-assessments credentials),
            accuracy-rating: (get accuracy-percentage credentials),
            current-stake: (get staked-balance credentials),
            authorization: (get authorization-status credentials),
            last-activity: (get last-activity credentials)
        })
        ERR-DOMAIN-NOT-FOUND))

(define-read-only (get-system-health-status)
    (ok {
        operational-status: (is-system-operational),
        current-administrator: (var-get contract-administrator),
        active-stake-multiplier: (var-get stake-multiplier),
        registration-fee: (var-get domain-registration-fee),
        consensus-threshold: (var-get consensus-votes-required),
        base-collateral: base-collateral-amount,
        reputation-threshold: min-reputation-threshold,
        cooldown-period: report-cooldown-seconds
    }))

(define-read-only (get-participation-requirements)
    (ok {
        minimum-requirements: {
            collateral-stake: base-collateral-amount,
            reputation-score: min-reputation-threshold,
            cooldown-seconds: report-cooldown-seconds
        },
        current-parameters: {
            stake-multiplier: (var-get stake-multiplier),
            registration-cost: (var-get domain-registration-fee),
            consensus-votes: (var-get consensus-votes-required)
        },
        system-status: {
            is-operational: (is-system-operational),
            administrator: (var-get contract-administrator)
        }
    }))