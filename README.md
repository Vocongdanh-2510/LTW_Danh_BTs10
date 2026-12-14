# Bài Tập Tuần 10 — Spring Boot 4 + Spring Security 7 + Nimbus JOSE+JWT + Refresh/Revoke Token

- **Sinh viên:** Võ Công Danh
- **MSSV:** 24110010
- **Mục tiêu:**
  1. Xây dựng hệ thống xác thực & phân quyền Stateless RESTful API bằng JWT với Spring Boot 4 & Spring Security 7.
  2. Sử dụng thư viện **Nimbus JOSE + JWT** (`com.nimbusds:nimbus-jose-jwt`) thay thế JJWT để tạo, ký (`HS256` / `MACSigner`), xác thực (`MACVerifier`) và giải mã `SignedJWT` / `JWTClaimsSet`.
  3. Bổ sung quản lý vòng đời token (**Refresh Token Rotation** & **Revoke Token / Logout / Revoke All**) lưu trực tiếp trong Database SQL Server (`webst10`).

---

## 1. Thiết Kế Cơ Sở Dữ Liệu (`webst10` — SQL Server)

### Sơ đồ quan hệ (ER Diagram)
```mermaid
erDiagram
    ROLES ||--o{ USERS : "has"
    USERS ||--o{ PRODUCTS : "owns"
    USERS ||--o{ TOKENS : "issues"
    ROLES {
        bigint id PK
        varchar name UK
    }
    USERS {
        bigint id PK
        varchar username UK
        varchar email UK
        varchar password
        nvarchar full_name
        varchar images
        bit enabled
        datetime2 created_at
        bigint role_id FK
    }
    PRODUCTS {
        bigint id PK
        nvarchar name
        nvarchar description
        decimal price
        datetime2 created_at
        bigint user_id FK
    }
    TOKENS {
        bigint id PK
        varchar jti UK
        varchar token
        varchar token_type
        bit revoked
        bit expired
        datetime2 expires_at
        datetime2 created_at
        bigint user_id FK
    }
```

### Chi tiết bảng `tokens` (Quản lý Refresh Token & Revoke Token)
| Cột | Kiểu dữ liệu | Ràng buộc | Mô tả |
| :--- | :--- | :--- | :--- |
| `id` | `BIGINT` | `PRIMARY KEY`, `IDENTITY` | Mã bản ghi token |
| `jti` | `VARCHAR(100)` | `NOT NULL`, `UNIQUE`, `INDEX` | JWT ID duy nhất (`UUID`) dùng để đối chiếu & thu hồi tức thì |
| `token` | `VARCHAR(1500)` | `NOT NULL` | Chuỗi SignedJWT đầy đủ |
| `token_type` | `VARCHAR(20)` | `NOT NULL` | `ACCESS` hoặc `REFRESH` |
| `revoked` | `BIT` | `NOT NULL` | Trạng thái thu hồi (`true` = bị chặn ngay lập tức) |
| `expired` | `BIT` | `NOT NULL` | Trạng thái hết hạn |
| `expires_at` | `DATETIME2` | `NOT NULL` | Thời điểm hết hạn |
| `created_at` | `DATETIME2` | `NOT NULL` | Thời điểm phát hành |
| `user_id` | `BIGINT` | `FOREIGN KEY` -> `users(id)`, `NOT NULL` | Người dùng sở hữu token |

---

## 2. Cơ Chế Hoạt Động Nimbus JOSE + JWT & Quản Lý Token

1. **Tạo & Ký JWT (`NimbusJwtService`):**
   - Dùng `JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT)` + `JWTClaimsSet.Builder` (gồm `sub`, `iss`, `jti`, `iat`, `exp`, `userId`, `email`, `fullName`, `role`, `tokenType`).
   - Ký bằng `SignedJWT.sign(new MACSigner(secretBytes))`.
2. **Xác Thực Request (`JwtAuthenticationFilter`):**
   - Đọc header `Authorization: Bearer <accessToken>`.
   - Verify chữ ký bằng `MACVerifier`, kiểm tra `exp`, `iss`, `tokenType == ACCESS`.
   - Kiểm tra trong bảng `tokens` theo `jti`: chỉ hợp lệ khi `!revoked && !expired` -> khắc phục nhược điểm không thể thu hồi ngay lập tức của JWT thuần.
3. **Refresh Token Rotation (`/api/auth/refresh`):**
   - Kiểm tra chữ ký Nimbus & kiểm tra Refresh Token trong DB chưa bị `revoked`/`expired`.
   - Thu hồi Refresh Token cũ và phát hành cặp `Access Token` + `Refresh Token` mới lưu vào DB.
4. **Revoke Token (`/api/auth/logout`, `/api/auth/revoke`, `/api/auth/revoke-all`, `/api/admin/tokens/{id}/revoke`):**
   - Đánh dấu `revoked = true, expired = true` trong bảng `tokens`; Access Token bị thu hồi sẽ bị từ chối `401 Unauthorized` ngay ở request tiếp theo.

---

## 3. Danh Sách REST API Endpoints

| Method | Endpoint | Quyền | Mô tả |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/register` | `permitAll` | Đăng ký user mới, trả về cặp Access + Refresh Token |
| `POST` | `/api/auth/login` | `permitAll` | Đăng nhập bằng `username` hoặc `email`, cấp cặp JWT |
| `POST` | `/api/auth/refresh` | `permitAll` | Làm mới token từ `refreshToken` (Rotate token cũ) |
| `POST` | `/api/auth/logout` (`/api/auth/revoke`) | `authenticated` | Thu hồi Access Token hiện tại & Refresh Token gửi kèm |
| `POST` | `/api/auth/revoke-all` | `authenticated` | Thu hồi toàn bộ token của user (đăng xuất mọi thiết bị) |
| `GET` | `/api/users/me` | `authenticated` | Lấy thông tin profile user từ Nimbus JWT |
| `GET` | `/api/products` | `authenticated` | Lấy danh sách sản phẩm |
| `POST` | `/api/products` | `authenticated` | Tạo sản phẩm mới |
| `DELETE` | `/api/products/{id}` | `authenticated` | Xóa sản phẩm |
| `GET` | `/api/tokens/my` | `authenticated` | Xem danh sách token của bản thân trong DB |
| `POST` | `/api/tokens/{id}/revoke` | `authenticated` | Tự thu hồi 1 token cụ thể của bản thân |
| `GET` | `/api/admin/users` | `ROLE_ADMIN` | Admin xem toàn bộ user |
| `GET` | `/api/admin/tokens` | `ROLE_ADMIN` | Admin xem toàn bộ token trong DB |
| `POST` | `/api/admin/tokens/{id}/revoke` | `ROLE_ADMIN` | Admin thu hồi bất kỳ token nào |

---

## 4. Cấu Trúc Thư Mục

```text
24110010_VoCongDanh_LTWs10/
├── .env                                    # Biến môi trường DB webst10 & JWT_SECRET
├── .env.example                            # File biến môi trường mẫu
├── .gitignore
├── pom.xml                                 # Spring Boot 4.2.0 (Java 21 LTS), Nimbus JOSE+JWT 10.0.2, MapStruct 1.6.3
├── README.md
└── src/main/
    ├── java/vn/iotstar/
    │   ├── JwtNimbusApplication.java
    │   ├── config/
    │   │   ├── BrowserLauncher.java        # Tự mở trình duyệt tại http://localhost:8082/
    │   │   ├── DataInitializer.java        # Seed ROLE_USER, ROLE_ADMIN, admin, user01 & products mẫu
    │   │   ├── EncodingConfig.java         # UTF-8 filter
    │   │   └── SecurityConfig.java         # Stateless SecurityFilterChain + JwtAuthenticationFilter
    │   ├── controller/
    │   │   ├── AuthController.java
    │   │   ├── GlobalExceptionHandler.java
    │   │   ├── HomeController.java
    │   │   ├── ProductController.java
    │   │   ├── TokenController.java
    │   │   └── UserController.java
    │   ├── dto/
    │   │   ├── ApiResponse.java
    │   │   ├── AuthResponse.java
    │   │   ├── LoginRequest.java
    │   │   ├── ProductDTO.java
    │   │   ├── RefreshTokenRequest.java
    │   │   ├── RegisterRequest.java
    │   │   ├── RevokeTokenRequest.java
    │   │   ├── TokenInfoDTO.java
    │   │   └── UserDTO.java
    │   ├── entity/
    │   │   ├── Product.java
    │   │   ├── Role.java
    │   │   ├── Token.java
    │   │   ├── TokenType.java
    │   │   └── User.java
    │   ├── mapper/
    │   │   ├── ProductMapper.java
    │   │   ├── TokenMapper.java
    │   │   └── UserMapper.java
    │   ├── repository/
    │   │   ├── ProductRepository.java
    │   │   ├── RoleRepository.java
    │   │   ├── TokenRepository.java
    │   │   └── UserRepository.java
    │   ├── security/
    │   │   ├── CustomUserDetails.java
    │   │   ├── CustomUserDetailsService.java
    │   │   ├── JwtAuthenticationFilter.java
    │   │   └── NimbusJwtService.java
    │   └── service/
    │       ├── AuthService.java
    │       ├── ProductService.java
    │       ├── TokenService.java
    │       └── impl/
    │           ├── AuthServiceImpl.java
    │           ├── ProductServiceImpl.java
    │           └── TokenServiceImpl.java
    └── resources/
        ├── application.properties
        ├── static/css/app.css
        └── templates/index.html            # Giao diện Web kiểm thử trực quan JWT/Refresh/Revoke
```

---

## 5. Tài Khoản Mẫu & Cách Chạy

### Tài khoản seed tự động (`DataInitializer`)
- **Admin:** `admin` / `trungnh@hcmute.edu.vn` / `123456` (`ROLE_ADMIN`)
- **User:** `user01` / `user01@gmail.com` / `123456` (`ROLE_USER`)

### Khởi chạy
1. Kết nối SQL Server (`localhost` hoặc `MSI\MSSQLSERVER01`), database **`webst10`**. Điền `DB_USERNAME`, `DB_PASSWORD` trong `.env`.
2. Chạy `JwtNimbusApplication` trong IntelliJ IDEA hoặc:
   ```bash
   mvn spring-boot:run
   ```
3. Trình duyệt tự động mở tại `http://localhost:8082/` để test trực tiếp Login, Decode Nimbus JWT, Refresh Token, Revoke Token và gọi các API được bảo vệ.

---

## 6. Checklist Đạt Đầy Đủ Yêu Cầu Bài Tập

- [x] **Bài tập ví dụ trong bài giảng JWT:** Xác thực & phân quyền Stateless (`SessionCreationPolicy.STATELESS`) với Spring Security 7, `JwtAuthenticationFilter` xác thực `Authorization: Bearer <token>`, đầy đủ API Register, Login, Profile (`/api/users/me`), CRUD Product (`/api/products`), Admin Users (`/api/admin/users`) và giao diện kiểm thử trực quan tại `/`.
- [x] **Sử dụng thư viện Nimbus JOSE + JWT thay thế JJWT:** Tích hợp `com.nimbusds:nimbus-jose-jwt` (`10.0.2`), triển khai ký & xác thực bằng `JWSHeader` (`HS256`), `JWTClaimsSet` (`sub`, `iss`, `jti`, `iat`, `exp` + custom claims), `SignedJWT`, `MACSigner`, `MACVerifier` (không dùng JJWT).
- [x] **Quản lý Token (`Refresh Token`, `Revoke Token`) trong Database (`webst10`):**
  - Lưu cả `ACCESS` và `REFRESH` token trong bảng `tokens` kèm `jti`, `revoked`, `expired`, `expires_at`.
  - Hỗ trợ **Refresh Token Rotation** (`POST /api/auth/refresh`): thu hồi Refresh Token cũ và cấp cặp Access + Refresh Token mới.
  - Hỗ trợ **Revoke Token** tức thì (`/api/auth/logout`, `/api/auth/revoke`, `/api/auth/revoke-all`, `/api/tokens/{id}/revoke`, `/api/admin/tokens/{id}/revoke`) và kiểm tra trạng thái thu hồi trong DB tại `JwtAuthenticationFilter`.
- [x] **Kiểm tra biên dịch:** `mvn clean compile` đạt **BUILD SUCCESS** (Java 21 LTS, MapStruct 1.6.3, Lombok).
