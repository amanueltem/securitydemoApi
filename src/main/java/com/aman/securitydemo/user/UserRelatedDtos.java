package com.aman.securitydemo.user;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.List;
    record LoginResponse(
            String message,
            UserResponse user,
            String accessToken,
            String refreshToken
    ) {}
    record RegistrationRequestInternal(
            @NotBlank(message = "Full name is mandatory")
            String fullName,
            @Email(message = "it must be in Email Format")
            @NotBlank(message = "Email is mandatory")
            String email,
            @NotBlank(message = "Active Directory username is required.")
            String adUserName
    ) {}
record RegistrationRequestExternal(
        @NotBlank(message = "Full name is mandatory")
        String fullName,
        @Email(message = "it must be in Email Format")
        @NotBlank(message = "Email is mandatory")
        String email,
        @NotBlank(message = "password is required.")
        @Size(min = 8,message = "password should be at least 8 characters.")
        String password
) {}
record UserResponse(
        String fullName,
        String email,
        List<String> roles
) {}

