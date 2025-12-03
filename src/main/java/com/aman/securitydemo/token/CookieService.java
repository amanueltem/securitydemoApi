package com.aman.securitydemo.token;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.time.Duration;

@Service
public class CookieService {
    public void setTokenCookies(HttpServletResponse response, String accessToken, String refreshToken) {
        ResponseCookie accessTokenCookie = ResponseCookie.from("s1", accessToken)
                .httpOnly(true)
                .secure(false)                   // false for localhost
                .sameSite("Lax")                // Lax works for same-site
                .path("/")
                .maxAge(Duration.ofSeconds(30))
                .build();

        ResponseCookie refreshTokenCookie = ResponseCookie.from("s2", refreshToken)
                .httpOnly(true)
                .secure(false)
                .sameSite("Lax")
                .path("/")
                .maxAge(Duration.ofDays(7))
                .build();

        response.addHeader(HttpHeaders.SET_COOKIE, accessTokenCookie.toString());
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.toString());
    }

}
