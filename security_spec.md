# Security Specification — Goedang Kopi Braga

## 1. Data Invariants
1. Every `Order` must belong to a valid existing `outletId` (`exists(/databases/$(database)/documents/outlets/$(incoming().outletId))`), reference `userId == request.auth.uid`, initialize in `status == 'pending'`, and enforce server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
2. `UserPrivateProfile` containing PII (`email`, `phone`, `defaultAddress`) is isolated under `/users/{userId}/private/{docId}` and readable/writable strictly by the owning user or verified admin.
3. Customers cannot escalate privileges, modify `menuItems`, `vouchers`, or `outlets`, or advance their own order status from `pending` to `brewing`/`ready`/`completed`. Only verified admins (`wmpserver@gmail.com` or `admins/{uid}`) may transition order fulfillment states.
4. Once an order reaches a terminal state (`completed` or `cancelled`), non-admin updates are strictly rejected.
5. `list` queries on `/orders` enforce `isAdmin() || resource.data.userId == request.auth.uid` at the rule level.

## 2. Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Identity Spoofing on Order Create**: Authenticated user `alice` creates `/orders/ord_1` with `userId: "bob"`.
2. **State Shortcutting on Order Create**: User `alice` creates `/orders/ord_1` with `status: "completed"`.
3. **Shadow Field Injection on Order Create**: User `alice` creates `/orders/ord_1` with extra field `isPaidOverride: true`.
4. **Unverified Email Bypass**: Attacker attempts write with `email_verified: false`.
5. **Client Timestamp Forgery**: User `alice` creates `/orders/ord_1` with backdated `createdAt`.
6. **Privilege Escalation on Loyalty Doc**: User `alice` updates `/users/alice` with `tier: "Braga Gold"` and `loyaltyPoints: 999999` or injects `role: "admin"`.
7. **Unauthorized Status Advancement**: Customer `alice` updates `/orders/ord_1` from `pending` to `ready`.
8. **Terminal State Mutation**: Customer `alice` updates `/orders/ord_1` after `status == "completed"`.
9. **PII Blanket Read**: User `bob` attempts `get` on `/users/alice/private/profile`.
10. **Unscoped List Scraping**: User `alice` executes `getDocs(collection(db, 'orders'))` without `where('userId', '==', 'alice')`.
11. **Path Variable Poisoning**: User creates `/orders/invalid$id*with>128chars...` failing `isValidId()`.
12. **Catalog Tampering**: Non-admin user updates `/menuItems/es-kopi-goedang` setting `basePrice: 1`.
