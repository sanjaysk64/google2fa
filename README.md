# Spring Boot 2FA with AeroGear TOTP

This is a minimal Spring Boot app that demonstrates username/password login with a second factor (TOTP) using the AeroGear library.

## How it works
- Register a user at `/register`. A TOTP secret is generated and 2FA is enabled for that user. Scan the QR code with Google Authenticator, Authy, 1Password, etc.
- Log in at `/login`. If the user has 2FA enabled, the app will redirect to `/2fa` to enter the 6‑digit code.
- After successful verification, you are logged in and redirected to `/`.

## Build & Run
```bash
mvn spring-boot:run
# open http://localhost:8080
```

## Notes
- Data is stored in an in‑memory H2 database. Change `application.properties` if you want a persistent DB.
- The project uses Spring Boot 3.3, Java 17, and `org.jboss.aerogear:aerogear-otp-java`.
- To adapt this into the Baeldung `spring-security-registration` project, copy the `TwoFaController`, the QR endpoint, the session flag logic (`PENDING_2FA_USER`), and the `AuthenticationSuccessHandler` from `SecurityConfig`, then add the templates.
