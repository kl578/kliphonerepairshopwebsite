# Security Specification — KL iPhone Repair

## 1. Data Invariants
1. **PII Isolation**: Customer PII (`customerName`, `customerPhone`, `customerEmail`) resides exclusively in `/bookings/{bookingId}` and `/inquiries/{inquiryId}`, which can NEVER be listed or read by unauthenticated visitors or non-admin users (except a signed-in user reading their own booking).
2. **Atomic Tracker Creation**: A public `/repairTrackers/{trackingCode}` document contains zero PII and can only be created either by an Admin OR atomically in the same Firestore batch as its corresponding `/bookings/{bookingId}` document (`existsAfter` + `getAfter`), strictly locked to initial status `'Received'`.
3. **Catalog & Settings Integrity**: Only verified Admins (`email_verified == true` and either the bootstrapped owner email or a document in `/admins/{uid}`) may create, update, or delete `/settings`, `/services`, `/deviceModels`, `/pricingRules`, `/accessories`, and `/blogPosts`.
4. **No Self-Privilege Escalation**: Users cannot create or modify `/admins/{uid}` unless already an existing verified Admin.
5. **Temporal Integrity**: All `createdAt` and `updatedAt` timestamps on mutations must equal `request.time`, and `createdAt` is immutable on update.
6. **No List Scraping on Sensitive Collections**: `/repairTrackers` allows single-document `get` by exact tracking code only (`allow list: if isAdmin();`). `/bookings` and `/inquiries` forbid unauthenticated reads and enforce owner/admin checks.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Shadow Field Injection on Booking**: `{ ..., isVerified: true, adminOverride: true }` -> Rejected by `hasOnly(...)` key check.
2. **Status Skipping on Booking Create**: `{ ..., status: 'Completed' }` -> Rejected; public create requires `status == 'Received'`.
3. **Orphaned Tracker Injection**: Creating `/repairTrackers/KLR-FAKE01` without an atomic `/bookings` write -> Rejected by `existsAfter` / `getAfter` gate.
4. **PII Leak in Tracker**: Adding `customerPhone` to `/repairTrackers/{code}` -> Rejected by strict `hasOnly(...)` schema on `RepairTracker`.
5. **Unverified Email Admin Spoof**: Token with `email: 'ashtradingmy@gmail.com'` and `email_verified: false` -> Rejected by `request.auth.token.email_verified == true`.
6. **Self-Assigned Admin Record**: Non-admin writing `/admins/{attackerUid}` with `{ role: 'owner' }` -> Rejected by `isAdmin()`.
7. **ID Poisoning**: Creating `/bookings/../../etc/passwd` or 500-char ID -> Rejected by `isValidId(bookingId)` (`^[a-zA-Z0-9_\-]+$`, `<= 128`).
8. **Denial-of-Wallet String Bloat**: Submitting a 50KB `notes` field on `/bookings` or `/inquiries` -> Rejected by `notes.size() <= 1000`.
9. **Timestamp Backdating**: Submitting `createdAt` from 2020 -> Rejected by `createdAt == request.time`.
10. **Customer UID Spoofing**: Signed-in user creating a booking with `customerUid: 'another-user-uid'` -> Rejected (`customerUid == request.auth.uid` when signed in, `'guest'` when unauthenticated).
11. **Inquiry Status Tampering**: Public user creating an inquiry with `status: 'Quoted'` -> Rejected; public inquiry create mandates `status == 'New'`.
12. **Catalog Price Tampering**: Non-admin attempting `update` on `/pricingRules/{id}` to set `priceMyr: 1` -> Rejected by `isAdmin()`.
