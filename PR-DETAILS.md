## Overview

This PR implements a decentralized credential verification system for educational institutions to issue and verify credentials on the blockchain.

## Changes

### Contract: credential-issuer

A comprehensive Clarity smart contract that manages credential issuance, verification, and revocation.

**Core Features:**
- Issuer registration and management
- Credential issuance with cryptographic hashes
- Credential revocation with reason tracking
- Batch credential issuance for efficiency
- Comprehensive verification system
- Expiry date management

**Key Functions:**
- `register-issuer`: Register educational institutions as credential issuers
- `deactivate-issuer`: Disable issuer accounts
- `issue-credential`: Issue individual credentials with metadata
- `revoke-credential`: Revoke credentials with documented reasons
- `batch-issue-credential`: Issue multiple credentials efficiently
- `verify-credential`: Check credential authenticity and status
- `is-credential-valid`: Validate credential including expiry checks

**Data Management:**
- Tracks all issued credentials with complete metadata
- Maintains issuer statistics and registration history
- Maps credentials to recipients for easy lookup
- Records revocation history with timestamps
- Supports credential expiry dates
- Indexes credentials by both issuer and recipient

## Technical Details

- **Language**: Clarity
- **Lines of Code**: 309
- **Contract Size**: Production-ready implementation with comprehensive features
- **Error Handling**: 9 distinct error codes covering all edge cases

## Security Features

- Owner-only issuer registration
- Issuer authorization checks for credential operations
- Revocation protection (cannot revoke twice)
- Expiry date validation
- Immutable credential records
- Cryptographic hash storage for verification

## Data Structures

**Issuer Record:**
- Name, active status, total issued count
- Registration block height for audit trail

**Credential Record:**
- Issuer and recipient principals
- Credential type and cryptographic hash
- Issue date and optional expiry date
- Revocation status with reason
- Flexible metadata field (500 chars)

## Use Cases

- Universities issuing degrees and diplomas
- Online platforms certifying course completions
- Professional bodies issuing licenses
- Corporate training certifications

## Implementation Highlights

The contract includes:
- Dual indexing system for efficient credential lookups
- Batch issuance for processing multiple credentials
- Comprehensive read-only functions for verification
- Built-in statistics tracking
- Flexible metadata system for extensibility
