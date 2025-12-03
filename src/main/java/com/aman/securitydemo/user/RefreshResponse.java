package com.aman.securitydemo.user;
public record RefreshResponse(
        String message,
        String accessToken,
        String refreshToken
) {}