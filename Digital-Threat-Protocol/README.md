# Decentralized Web Security Reputation System (DWSRS)

A blockchain-based collaborative security assessment platform that incentivizes community-driven threat detection and domain security verification through reputation scoring, collateral staking, and consensus-based validation mechanisms.

## Overview

The DWSRS smart contract maintains a decentralized registry of trusted domains and threat intelligence, enabling security analysts to submit threat reports, verify domain security status, and build reputation through accurate assessments. The system uses economic incentives through collateral staking to ensure quality contributions.

## Key Features

### Domain Security Registry
- Register domains for security monitoring with SSL certificate verification
- Track trust classification, risk scores, and incident history
- Maintain collateral-backed security profiles

### Threat Intelligence Reporting
- Submit threat reports with evidence and severity assessments
- Cooldown periods prevent spam submissions
- Reputation-gated access ensures quality reporters

### Consensus-Based Verification
- Multi-analyst verification of threat reports
- Reputation adjustments based on verification outcomes
- Stake-weighted validation system

### Analyst Credential Management
- Collateral-backed analyst registration
- Performance tracking and accuracy metrics
- Reputation scoring system

## System Constants

### Economic Parameters
- Base collateral requirement: 1,000,000 STX
- Minimum reputation threshold: 50 points
- Report cooldown period: 24 hours (86,400 seconds)
- Audit interval: 30 days (2,592,000 seconds)

### Validation Limits
- Domain URL length: 3-255 characters
- Certificate hash length: 5-50 characters
- Evidence description: 10-500 characters
- Threat level range: 1-100
- Security rating range: 1-10

### Reputation Adjustments
- Threat confirmation bonus: +15 points
- False report penalty: -3 points
- Report submission reward: +5 points

## Core Functions

### Domain Management

#### `register-domain-for-monitoring`
Registers a domain for security monitoring with SSL certificate hash.

**Parameters:**
- `domain-url` (string-ascii 255): Domain to monitor
- `ssl-certificate-hash` (string-ascii 50): SSL certificate fingerprint

**Access:** Contract administrator only
**Collateral Required:** Base amount × stake multiplier

#### `get-domain-security-profile`
Retrieves complete security profile for a domain.

**Parameters:**
- `domain-url` (string-ascii 255): Target domain

**Returns:** Domain security data or error if not found

### Threat Intelligence

#### `submit-threat-intelligence-report`
Submits a threat report for community verification.

**Parameters:**
- `target-domain` (string-ascii 255): Domain being reported
- `evidence-description` (string-ascii 500): Threat evidence
- `threat-severity-level` (uint): Severity rating (1-100)

**Requirements:**
- Minimum reputation threshold met
- Cooldown period elapsed
- Valid evidence format

#### `verify-threat-report-consensus`
Verifies submitted threat reports through consensus mechanism.

**Parameters:**
- `target-domain` (string-ascii 255): Domain under review
- `verification-outcome` (bool): True if threat confirmed

**Access:** Verified analysts with sufficient stake

### Analyst Operations

#### `register-as-security-analyst`
Registers as a verified security analyst with collateral stake.

**Parameters:**
- `initial-stake` (uint): Collateral amount to stake

**Requirements:**
- Minimum stake amount (base collateral)
- Sufficient STX balance

#### `get-analyst-performance-metrics`
Retrieves performance statistics for an analyst.

**Parameters:**
- `analyst-address` (principal): Analyst's address

**Returns:** Assessment count, accuracy rating, stake amount, status

### Administrative Controls

#### `update-stake-multiplier`
Adjusts the collateral multiplier for domain registration.

**Parameters:**
- `new-multiplier` (uint): New stake multiplier (1-10)

**Access:** Contract administrator only

#### `toggle-system-maintenance`
Enables or disables system maintenance mode.

**Parameters:**
- `suspend-system` (bool): True to suspend operations

**Access:** Contract administrator only

#### `transfer-administration`
Transfers administrative control to a new address.

**Parameters:**
- `new-admin` (principal): New administrator address

**Access:** Current administrator only

#### `configure-economic-parameters`
Updates system economic parameters.

**Parameters:**
- `new-registration-fee` (uint): Domain registration fee (10-100,000)
- `new-consensus-votes` (uint): Required consensus votes (1-100)

**Access:** Contract administrator only

## Data Structures

### Domain Security Registry
- Owner address and trust classification
- Registration timestamp and risk score
- Incident count and locked collateral
- Last verification and certificate hash

### Threat Intelligence Reports
- Reporter address and submission timestamp
- Evidence description and verification status
- Threat severity and impact assessment

### Analyst Activity Records
- Reports submitted and last submission time
- Reputation score and staked collateral
- Verified reports count

### Audit History
- Audit frequency and last audit timestamp
- Assigned auditor and security evaluation
- Compliance status

### Analyst Credentials
- Staked balance and completed assessments
- Accuracy percentage and last activity
- Authorization status

## Error Codes

### Access Control (100-106)
- 100: Unauthorized access
- 101: Domain already exists
- 102: Domain not found
- 103: System maintenance mode
- 104: Insufficient balance
- 105: Cooldown period active
- 106: Submission rate exceeded
- 107: Invalid timestamp

### Validation Errors (400-406)
- 400: Invalid URL format
- 401: Invalid certificate hash
- 402: Malformed evidence
- 403: Threat level out of range
- 404: Invalid security rating
- 405: Forbidden admin address
- 406: Parameter out of bounds

## Usage Examples

### Register Domain for Monitoring
```clarity
(register-domain-for-monitoring "example.com" "sha256:abc123...def456")
```

### Submit Threat Report
```clarity
(submit-threat-intelligence-report 
  "suspicious-site.com" 
  "Detected malware distribution from this domain"
  u85)
```

### Verify Threat Report
```clarity
(verify-threat-report-consensus "suspicious-site.com" true)
```

### Register as Analyst
```clarity
(register-as-security-analyst u1500000)
```

## Security Considerations

### Input Validation
All user inputs undergo comprehensive validation including length checks, format verification, and content sanitization to prevent injection attacks and malformed data.

### Economic Security
The collateral staking mechanism ensures analysts have economic incentive to provide accurate assessments. False reports result in reputation penalties, while accurate reports increase standing.

### Access Control
Administrative functions are restricted to the contract administrator, with proper authorization checks preventing unauthorized system modifications.

### Rate Limiting
Cooldown periods prevent spam submissions and ensure thoughtful analysis of threat reports.

## Integration Guidelines

### Prerequisites
- Stacks blockchain environment
- Sufficient STX balance for collateral requirements
- Understanding of reputation thresholds

### Getting Started
1. Register as a security analyst with required stake
2. Build reputation through accurate threat assessments
3. Participate in consensus verification processes
4. Monitor domain security profiles for threats

### Best Practices
- Thoroughly investigate domains before submitting reports
- Provide detailed evidence in threat descriptions
- Participate regularly in verification processes
- Maintain sufficient collateral for continued participation

## Contract Governance

The system includes administrative controls for parameter adjustment, maintenance mode activation, and system configuration updates. All administrative actions are logged and transparent to maintain community trust.

### Current Administrator Functions
- System maintenance toggle
- Economic parameter adjustment
- Stake multiplier updates
- Administrative transfer