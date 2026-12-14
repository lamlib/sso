# sso-dev

Máy chủ SSO chỉ để phát triển và kiểm thử. Nó làm đúng luồng OAuth 2 authorization code mà SSO nội bộ dùng, để `tool-manager` (thư mục `../0001`) đăng nhập trên máy dev giống như thật: có form đăng nhập, phiên SSO, đăng xuất.

Không dùng thư viện ngoài, không cần internet. Chỉ nghe trên `127.0.0.1`. Không bao giờ đưa lên server thật.

## Chạy

```powershell
npm start        # http://127.0.0.1:4800
npm test         # kiểm thử cả luồng
```

Biến môi trường tùy chọn: `PORT` (mặc định 4800), `HOST` (mặc định 127.0.0.1), `TOKEN_SECONDS` (thời hạn access token, mặc định 3600).

## Địa chỉ

| Địa chỉ | Việc |
|---------|------|
| `GET /authorize` | Kiểm tra `client_id` và `redirect_uri`; có phiên SSO thì cấp code ngay, không thì hiện form đăng nhập. `prompt=login` luôn hỏi lại. |
| `POST /login` | Form đăng nhập gửi về đây; đúng thì mở phiên SSO (8 giờ) và quay về ứng dụng với `code` và `state`. |
| `POST /token` | `grant_type=authorization_code` (code dùng một lần, hạn 60 giây, `redirect_uri` phải khớp) hoặc `refresh_token`. Client xác thực bằng Basic hoặc `client_id`/`client_secret` trong form. |
| `GET /user/current` | `Authorization: Bearer <token>` -> `{ "result": { loginName, name, department, email } }`. |
| `POST /check_token` | Thông tin token (`active`, `user_name`, `client_id`, `exp`). |
| `GET /logout?redirectUrl=` | Đóng phiên SSO rồi quay về `redirectUrl` (chỉ địa chỉ của client đã khai báo). |
| `GET /.well-known/jwks.json` | Khóa công khai của access token (JWT RS256, khóa mới mỗi lần khởi động). |
| `GET /` | Trang trạng thái: phiên hiện tại, các địa chỉ, các client. |

Code, token và phiên chỉ nằm trong bộ nhớ: khởi động lại SSO thì mọi người phải đăng nhập lại.

## Tài khoản và client

- `users.json`: tài khoản thử (`loginName`, `name`, `department`, `email`, `password`, `locked`). Sửa file là có hiệu lực ngay, không cần khởi động lại. `loginName` không phân biệt hoa thường khi đăng nhập. Có sẵn 11 tài khoản giống danh sách test UAT của `../0001/docs/guide/uat.md`: `nguyen.van.nhat` (quản trị, đặt trong `ADMIN_USERNAMES`), 9 người có vai trò của `seed-demo.mjs` (phòng công cụ, kỹ sư, hiện trường, hai người ký, mua hàng, chỉ xem, khách hàng, không vai trò) và `nguyen.thanh.binh` bị khóa.
- `clients.json`: các ứng dụng được phép (`clientId`, `clientSecret`, `redirectUris`). File này chứa secret nên không đưa vào git (`.gitignore`). Trên máy mới: chép `clients.example.json` thành `clients.json` rồi điền `clientSecret` (ví dụ `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`), và đặt cùng giá trị đó vào `OAUTH_CLIENT_SECRET` trong `../0001/.env.development`.

## Nối với tool-manager

Trong `../0001/.env.development`:

```
OAUTH_CLIENT_ID=tool-manager-dev
OAUTH_CLIENT_SECRET=<clientSecret trong clients.json>
OAUTH_AUTHORIZATION_URI=http://127.0.0.1:4800/authorize
OAUTH_ACCESS_TOKEN_URI=http://127.0.0.1:4800/token
OAUTH_USER_INFO_URI=http://127.0.0.1:4800/user/current
OAUTH_TOKEN_INFO_URI=http://127.0.0.1:4800/check_token
OAUTH_LOGOUT_URL=http://127.0.0.1:4800/logout
OAUTH_CALLBACK_URL=http://localhost:18279/tool-manager/api/auth/callback/ws-system
```

Chạy `npm start` ở đây, `npm run dev` ở `../0001`, rồi mở http://localhost:18279/tool-manager. Muốn đổi người (thử duyệt giữa nhiều người): bấm Đăng xuất trong ứng dụng, đăng nhập bằng tài khoản khác.

Tạo chứng từ demo qua API: `SEED_SSO_PASSWORD=<mật khẩu trong users.json> node scripts/seed-documents.mjs http://localhost:18279/tool-manager` (chạy ở `../0001`).
