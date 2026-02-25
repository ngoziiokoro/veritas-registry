Sentinel Pass is an on-chain KYC (Know Your Customer) identity verification registry that allows authorized verifiers to attest to the compliance status of user addresses. The identity-ledger contract manages the full KYC lifecycle: registering verifiers, submitting identity attestations, updating or revoking verification status, and allowing any on-chain consumer to query whether an address is currently verified — all without storing sensitive personal data on-chain.

Features:
Contract owner registers and removes trusted verifiers
Verifiers submit KYC attestations tied to a principal and verification tier
Three-tier verification system: basic, intermediate, and full
Attestations include an expiry block height for time-bounded compliance
Verifiers can revoke or update any attestation they issued
Any contract or dApp can query live verification status
Audit trail via per-address verification metadata