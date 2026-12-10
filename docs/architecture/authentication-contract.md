# Shared API authentication contract

All protected Express routes must use the single middleware exported from
`server/src/middleware/require-auth.js`:

```js
import { requireAuth } from '../middleware/require-auth.js';
router.get('/protected-resource', requireAuth, controller);
```

## Token contract

- Header: `Authorization: Bearer <JWT>`
- Signing algorithm: HS256 only.
- `sub`: required canonical user ID; whitespace-only subjects are rejected.
- `exp`: required expiration claim.
- `orgId`: optional active-organization context only. It is not proof of
  authorization; every controller/service must re-check the user's membership
  and role in the database for the requested organization/resource.
- Signing secret: `JWT_SECRET`, validated by the central environment schema
  and required to contain at least 32 characters by the middleware.

## Request identity

After authentication, `req.user` has one shape:

```js
{
  id: string,
  name: string,
  email: string,
  organizationId?: string
}
```

The middleware reloads the user from the database on every request. Missing
users and users with `isActive === false` receive 401, so deactivation
invalidates existing tokens immediately. The `isActive` check is
forward-compatible with the account-deactivation schema migration in PR #88.

## Integration requirements for feature PRs

- PR #84: remove the custom HMAC verifier and header-based identity. Import
  this middleware. Do not trust `x-user-id` or `x-org-id`. Keep membership
  checks in the comment controller; derive organization scope from the task
  and verify membership, or verify the optional `req.user.organizationId`
  against the database.
- PR #88: remove its local `authenticate.js`; use this middleware. Keep
  database active-account enforcement in this shared middleware.
- PR #92: remove its local `auth.middleware.js`; use this middleware. Keep
  owner and tenant authorization in the membership service.

Do not implement separate JWT parsing, signature verification, user lookup,
or account-active checks in feature controllers or route modules.
