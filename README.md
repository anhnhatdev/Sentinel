# Sentinel — Enterprise Authentication & Authorization API

Sentinel is a production-grade Authentication, Authorization, and Session Management Web API built with **.NET 8** and **ASP.NET Core Identity**, following Clean Architecture principles. It implements industry-proven security patterns rather than custom crypto reinventing: JWT access tokens, cryptographically secure refresh token rotation with reuse detection, TOTP multi-factor authentication, Google OAuth with identity linking, role-based access control (RBAC), rate limiting, and global session revocation.

---

## Key Features & Security Architecture

- **JWT Access Tokens (15 min TTL)**: Compact, stateless claims-based authentication signed with HMAC-SHA256.
- **Refresh Token Rotation (30 days TTL)**:
  - Tokens are never stored plaintext; only SHA-256 hashes are persisted in the database.
  - Automatic single-use rotation upon refresh request.
  - **Token Reuse Detection**: If an already revoked refresh token is submitted (indicating potential token theft), the entire active session chain for that user is immediately revoked.
  - Per-user semaphore locks to protect against concurrent rotation race conditions.
- **Multi-Factor Authentication (TOTP / 2FA)**:
  - RFC 6238 compliant TOTP using `Otp.NET`.
  - Secret keys encrypted at rest using AES-256 before database storage.
  - Generates Base64 PNG QR codes for Google Authenticator / Microsoft Authenticator.
  - 10 single-use emergency backup recovery codes (hashed in DB).
- **Google OAuth & Identity Linking**:
  - External authentication callback with verified email check.
  - Links external login accounts seamlessly to existing local users with matching verified emails.
- **Global Session Revocation (Logout Everywhere)**:
  - Changing `SecurityStamp` instantly invalidates outstanding JWT access tokens across all devices via token validation events.
- **Rate Limiting**:
  - IP-partitioned rate limiting on sensitive auth endpoints (`/login`, `/refresh`, `/forgot-password`, `/register`) to thwart brute-force and credential stuffing attacks.
- **Structured Auditing & Logging**:
  - Serilog integration with structured console and daily rolling file sinks.
- **RFC 7807 Problem Details**:
  - Consistent error responses across all endpoints.

---

## Project Structure (Clean Architecture)

```
Sentinel/
├── Sentinel.Api/              # Controllers, Middlewares, Rate Limiting, OpenAPI/Swagger, Program.cs
├── Sentinel.Application/      # DTOs, Service Interfaces, Core Business Logic & Orchestration
├── Sentinel.Domain/           # Entities (ApplicationUser, RefreshToken, MfaRecoveryCode), Enums, Result pattern
├── Sentinel.Infrastructure/   # EF Core AppDbContext, Migrations, Seeders, TokenService, MfaService, SendGrid
├── Sentinel.Tests/            # Unit test suite & WebApplicationFactory Integration tests
├── test-client/               # Static HTML/JS interactive testbed client
├── docker-compose.yml         # Container composition (API + SQL Server 2022)
└── Dockerfile                 # Multi-stage production build
```

---

## Database Schema Highlights

- **`AspNetUsers`**: Extended from `IdentityUser<Guid>` with `FullName`, encrypted `MfaSecretKey`, `TwoFactorEnabled`, `SecurityStamp`, and `LockoutEnd`.
- **`RefreshTokens`**: Stores `TokenHash` (SHA-256), `ExpiresAt`, `RevokedAt`, `ReplacedByTokenHash`, and `CreatedByIp`.
- **`MfaRecoveryCodes`**: Stores `CodeHash` (SHA-256), `UserId`, and `UsedAt`.
- **`AspNetUserRoles` / `AspNetRoles`**: Default roles seeded (`Admin`, `Manager`, `User`).
- **`AspNetUserLogins`**: Identity provider linkage for Google OAuth.

---

## Getting Started

### Prerequisites
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (8.0.400 or later)
- [SQL Server](https://www.microsoft.com/sql-server) or [Docker Desktop](https://www.docker.com/)

### 1. Running with Docker Compose (Recommended)

```bash
docker-compose up --build -d
```

The API will be available at `http://localhost:5000` and Swagger documentation at `http://localhost:5000/index.html`.

### 2. Running Locally with .NET CLI

1. Update the connection string in `Sentinel.Api/appsettings.json` or use User Secrets:
   ```bash
   dotnet user-secrets set "ConnectionStrings:DefaultConnection" "Server=localhost;Database=Sentinel;Trusted_Connection=True;TrustServerCertificate=True" --project Sentinel.Api
   ```

2. Apply database migrations:
   ```bash
   dotnet ef database update --project Sentinel.Infrastructure --startup-project Sentinel.Api
   ```

3. Run the API:
   ```bash
   dotnet run --project Sentinel.Api
   ```

4. Open Swagger UI at `https://localhost:5001` or `http://localhost:5000`.

---

## API Endpoints

### Authentication (`/api/auth`)
| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `POST` | `/api/auth/register` | Register new user account and dispatch verification email | No (Rate Limited) |
| `POST` | `/api/auth/login` | Authenticate credentials; returns JWT pair or MFA challenge | No (Rate Limited) |
| `POST` | `/api/auth/refresh` | Rotate refresh token for a new access/refresh pair | No (Rate Limited) |
| `POST` | `/api/auth/logout` | Revoke specific session refresh token | Yes (Bearer) |
| `POST` | `/api/auth/logout-all` | Revoke all sessions globally (invalidates SecurityStamp) | Yes (Bearer) |
| `GET` | `/api/auth/confirm-email` | Verify email address from link token | No |
| `POST` | `/api/auth/forgot-password`| Send password reset email | No (Rate Limited) |
| `POST` | `/api/auth/reset-password` | Reset password using reset token | No |

### Multi-Factor Authentication (`/api/mfa`)
| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `POST` | `/api/mfa/enroll` | Generate TOTP secret and QR code PNG | Yes (Bearer) |
| `POST` | `/api/mfa/verify-enroll` | Verify first OTP code to activate MFA & get 10 recovery codes | Yes (Bearer) |
| `POST` | `/api/mfa/verify-login` | Submit TOTP code or recovery code against temp token | No (Temp Token) |
| `POST` | `/api/mfa/disable` | Disable MFA using OTP code or account password | Yes (Bearer) |
| `GET` | `/api/mfa/recovery-codes`| Regenerate 10 emergency backup recovery codes | Yes (Bearer) |

### External Authentication (`/api/external-auth`)
| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `GET` | `/api/external-auth/google-login` | Redirect to Google OAuth consent screen | No |
| `GET` | `/api/external-auth/google-callback` | Process Google callback, link account, issue tokens | No |

### User Management (`/api/users`)
| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `GET` | `/api/users` | List paginated users with roles and lockout status | Admin |
| `GET` | `/api/users/{id}` | Retrieve specific user summary | Admin, Manager |
| `PUT` | `/api/users/{id}/roles` | Assign roles to a user | Admin |
| `POST` | `/api/users/{id}/lock` | Manually lock a user account | Admin |
| `POST` | `/api/users/{id}/unlock` | Unlock a locked user account | Admin |

---

## Testing

Run all unit and integration tests:

```bash
dotnet test
```

Test coverage includes:
- JWT token claim extraction and lifetime validation
- Refresh token rotation and token reuse detection
- Concurrency and race conditions
- TOTP verification and emergency recovery code redemption
- External login identity linking
- Full integration lifecycle: Register → Login → Refresh → Global Logout

---

## Interactive Verification Client

A standalone web application is available in `test-client/index.html`. You can serve it with any static web server (e.g. VS Code Live Server or `npx serve test-client -p 5500`) to test and visualize token rotation, MFA QR codes, and API responses in real-time.

---

## License
MIT License.
