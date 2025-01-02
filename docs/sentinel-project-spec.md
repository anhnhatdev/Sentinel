# Sentinel — Full Project Specification

## 1. Tổng quan

**Mục tiêu**: Xây dựng một REST API xác thực & phân quyền theo đúng chuẩn thực tế mà các công ty .NET dùng — ưu tiên thư viện/dịch vụ đã kiểm chứng thay vì tự viết lại các cơ chế bảo mật.

**Không thuộc phạm vi**: tự implement OAuth Authorization Server, tự viết crypto/hashing, tự xoay JWKS thủ công — những phần này thực tế dùng dịch vụ/thư viện có sẵn.

**Stack chính**:
- .NET 8, ASP.NET Core Web API
- ASP.NET Core Identity
- SQL Server + EF Core
- JWT Bearer (access token) + Refresh token (lưu DB)
- Google OAuth (`Microsoft.AspNetCore.Authentication.Google`)
- Otp.NET (TOTP/MFA)
- SendGrid (email xác thực, quên mật khẩu)
- Serilog (logging)
- Docker (deploy thử)

---

## 2. Kiến trúc thư mục

```
Sentinel/
├── Sentinel.Api/
│   ├── Controllers/
│   │   ├── AuthController.cs        # register, login, refresh, logout
│   │   ├── MfaController.cs         # enroll, verify, disable MFA
│   │   ├── ExternalAuthController.cs # Google login callback
│   │   └── UsersController.cs       # quản lý user (admin)
│   ├── Middleware/
│   │   └── ExceptionHandlingMiddleware.cs
│   ├── Program.cs
│   └── appsettings.json
│
├── Sentinel.Application/
│   ├── Services/
│   │   ├── ITokenService.cs / TokenService.cs
│   │   ├── IMfaService.cs / MfaService.cs
│   │   ├── IEmailService.cs / SendGridEmailService.cs
│   │   └── IAuthService.cs / AuthService.cs
│   ├── DTOs/
│   │   ├── RegisterRequest.cs
│   │   ├── LoginRequest.cs
│   │   ├── TokenResponse.cs
│   │   └── ...
│   └── Interfaces/
│
├── Sentinel.Domain/
│   ├── Entities/
│   │   ├── ApplicationUser.cs       # kế thừa IdentityUser
│   │   ├── RefreshToken.cs
│   │   └── MfaRecoveryCode.cs
│   └── Enums/
│       └── AppRole.cs
│
├── Sentinel.Infrastructure/
│   ├── Persistence/
│   │   ├── AppDbContext.cs
│   │   ├── Migrations/
│   │   └── Seed/RoleSeeder.cs
│   └── Auth/
│       ├── JwtSettings.cs
│       └── GoogleAuthOptions.cs
│
├── Sentinel.Tests/
│   ├── UnitTests/
│   └── IntegrationTests/
│
├── test-client/
│   └── index.html                   # trang HTML tĩnh test luồng Google OAuth
│
├── docker-compose.yml
└── Dockerfile
```

---

## 3. Database schema

### Bảng `AspNetUsers` (mở rộng từ Identity)

| Cột | Kiểu | Ghi chú |
|---|---|---|
| Id | uniqueidentifier | PK |
| Email | nvarchar | unique, dùng Identity mặc định |
| PasswordHash | nvarchar | Identity tự quản lý |
| EmailConfirmed | bit | |
| SecurityStamp | nvarchar | Identity dùng để vô hiệu token khi đổi mật khẩu |
| TwoFactorEnabled | bit | Identity built-in flag cho MFA |
| LockoutEnd | datetimeoffset | Identity built-in account lockout |
| MfaSecretKey | nvarchar | secret TOTP (encrypt trước khi lưu) |
| FullName | nvarchar | field mở rộng |
| CreatedAt | datetime2 | |

### Bảng `RefreshTokens`

| Cột | Kiểu | Ghi chú |
|---|---|---|
| Id | uniqueidentifier | PK |
| UserId | uniqueidentifier | FK → AspNetUsers |
| TokenHash | nvarchar | SHA-256 hash của refresh token, không lưu plaintext |
| ExpiresAt | datetime2 | |
| CreatedAt | datetime2 | |
| RevokedAt | datetime2 (nullable) | null = còn hiệu lực |
| ReplacedByTokenHash | nvarchar (nullable) | phục vụ audit chuỗi rotation |
| CreatedByIp | nvarchar | |

### Bảng `MfaRecoveryCodes`

| Cột | Kiểu | Ghi chú |
|---|---|---|
| Id | uniqueidentifier | PK |
| UserId | uniqueidentifier | FK |
| CodeHash | nvarchar | hash của recovery code |
| UsedAt | datetime2 (nullable) | null = chưa dùng |

### Bảng `AspNetRoles` / `AspNetUserRoles`
Dùng nguyên bản Identity: `Admin`, `Manager`, `User`.

### Bảng `AspNetUserLogins`
Dùng nguyên bản Identity để lưu liên kết Google login (identity linking) — không cần bảng tự tạo.

---

## 4. API Endpoints

### Auth
| Method | Endpoint | Mô tả | Auth |
|---|---|---|---|
| POST | `/api/auth/register` | Đăng ký, gửi email xác thực | Không |
| POST | `/api/auth/login` | Đăng nhập, trả access+refresh token (hoặc yêu cầu MFA) | Không |
| POST | `/api/auth/refresh` | Đổi refresh token lấy access token mới (rotation) | Không (dùng refresh token) |
| POST | `/api/auth/logout` | Thu hồi refresh token hiện tại | Có |
| POST | `/api/auth/logout-all` | Thu hồi mọi session (đổi SecurityStamp) | Có |
| GET | `/api/auth/confirm-email` | Xác nhận email qua link | Không |
| POST | `/api/auth/forgot-password` | Gửi email reset password | Không |
| POST | `/api/auth/reset-password` | Đặt lại mật khẩu bằng token | Không |

### MFA
| Method | Endpoint | Mô tả | Auth |
|---|---|---|---|
| POST | `/api/mfa/enroll` | Sinh secret + QR code | Có |
| POST | `/api/mfa/verify-enroll` | Xác nhận OTP đầu tiên để kích hoạt MFA | Có |
| POST | `/api/mfa/verify-login` | Xác nhận OTP khi login | Không (dùng temp token) |
| POST | `/api/mfa/disable` | Tắt MFA | Có |
| GET | `/api/mfa/recovery-codes` | Sinh lại recovery codes | Có |

### External Auth
| Method | Endpoint | Mô tả | Auth |
|---|---|---|---|
| GET | `/api/external-auth/google-login` | Redirect sang Google | Không |
| GET | `/api/external-auth/google-callback` | Nhận callback, tạo/link user, trả token | Không |

### Users (Admin)
| Method | Endpoint | Mô tả | Auth |
|---|---|---|---|
| GET | `/api/users` | Danh sách user | Admin |
| PUT | `/api/users/{id}/roles` | Gán role | Admin |
| POST | `/api/users/{id}/lock` | Khóa tài khoản thủ công | Admin |

---

## 5. Luồng nghiệp vụ chính

### 5.1 Login thường (có MFA)
1. `POST /auth/login` với email/password
2. Nếu sai → tăng `AccessFailedCount` (Identity tự xử lý lockout)
3. Nếu đúng nhưng `TwoFactorEnabled = true` → trả về `temp_token` ngắn hạn (2 phút), không phải access token thật
4. Client gọi `POST /mfa/verify-login` với `temp_token` + mã OTP
5. Đúng → trả access token + refresh token thật

### 5.2 Refresh token rotation
1. Client gửi refresh token cũ
2. Server hash token nhận được, so với `TokenHash` trong DB
3. Nếu `RevokedAt != null` (đã bị dùng trước đó) → **coi là bị đánh cắp**, revoke toàn bộ refresh token còn lại của user, trả lỗi buộc login lại
4. Nếu hợp lệ → revoke token cũ, tạo token mới, set `ReplacedByTokenHash`
5. Dùng `SemaphoreSlim` theo `userId` ở tầng service để tránh 2 request refresh song song race nhau

### 5.3 Login Google (identity linking)
1. Redirect `/external-auth/google-login` → Google login → callback về `/external-auth/google-callback`
2. Lấy email từ Google claims. Chỉ tin email nếu Google trả `email_verified = true`
3. Nếu email đã tồn tại trong `AspNetUsers` → link login (thêm record `AspNetUserLogins`), không tạo user trùng
4. Nếu chưa tồn tại → tạo user mới, `EmailConfirmed = true` (vì Google đã verify)
5. Trả access + refresh token như login thường

### 5.4 Logout everywhere
1. Gọi `IdentityUserManager.UpdateSecurityStampAsync(user)`
2. Middleware validate JWT phải kiểm tra `security_stamp` claim trong token còn khớp với DB không → nếu không khớp, từ chối dù access token chưa hết hạn theo `exp`

---

## 6. Yêu cầu phi chức năng (Non-functional)

| Hạng mục | Yêu cầu |
|---|---|
| Access token TTL | 15 phút |
| Refresh token TTL | 30 ngày |
| Password hashing | Identity mặc định (PBKDF2, đủ chuẩn) |
| Rate limiting | `/login`, `/refresh`, `/forgot-password`: tối đa 5 request/phút/IP (dùng `Microsoft.AspNetCore.RateLimiting`) |
| Account lockout | 5 lần sai → khóa 15 phút (Identity `Lockout` options) |
| CORS | Chỉ cho phép origin của `test-client` khi dev |
| Logging | Serilog, log mọi sự kiện: login thành công/thất bại, MFA thất bại, refresh token reuse detected |
| HTTPS | Bắt buộc, redirect HTTP → HTTPS |

---

## 7. Cấu hình môi trường (`appsettings.json` — mẫu, không chứa secret thật)

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=localhost;Database=Sentinel;Trusted_Connection=True;TrustServerCertificate=True"
  },
  "Jwt": {
    "Issuer": "Sentinel",
    "Audience": "SentinelClient",
    "AccessTokenMinutes": 15,
    "RefreshTokenDays": 30
  },
  "Google": {
    "ClientId": "",
    "ClientSecret": ""
  },
  "SendGrid": {
    "ApiKey": "",
    "FromEmail": "no-reply@sentinel.local"
  }
}
```
Secret thật lưu qua **User Secrets** (dev) hoặc **environment variables** (production) — không bao giờ commit vào git.

---

## 8. Lộ trình triển khai (7 giai đoạn)

| Giai đoạn | Nội dung | Kết quả kiểm chứng được |
|---|---|---|
| 1 | Setup solution, Identity, SQL Server, migration đầu tiên | Đăng ký/đăng nhập cơ bản chạy được qua Swagger |
| 2 | JWT access + refresh token, rotation, chống race condition | Test được luồng refresh, thử replay token cũ → bị revoke chuỗi |
| 2.5 | Email confirm + forgot/reset password qua SendGrid | Nhận được email thật, click link hoạt động |
| 3 | RBAC (role + policy) | Endpoint admin từ chối user thường |
| 4 | MFA (TOTP + recovery codes) | Quét QR bằng Google Authenticator, login yêu cầu OTP |
| 5 | Google login qua `test-client/index.html` | Đăng nhập Google, kiểm tra identity linking khi trùng email |
| 6 | Rate limiting, logout-all, Serilog, Docker | Chạy được bằng `docker-compose up`, log ghi đầy đủ sự kiện auth |

---

## 9. Checklist Definition of Done

- [ ] Không có secret nào hardcode trong code hoặc appsettings commit lên git
- [ ] Mọi endpoint nhạy cảm có rate limiting
- [ ] Refresh token luôn được hash trước khi lưu DB
- [ ] Token reuse detection hoạt động đúng (test bằng cách gọi lại refresh token cũ)
- [ ] MFA hoạt động với ứng dụng Authenticator thật, có recovery code dự phòng
- [ ] Google login xử lý đúng trường hợp email trùng và email chưa verify
- [ ] Toàn bộ chạy được trong Docker container, không phụ thuộc máy dev
- [ ] Có ít nhất bộ integration test cho luồng login → refresh → logout-all
