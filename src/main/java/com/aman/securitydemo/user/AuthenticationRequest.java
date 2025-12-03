package com.aman.securitydemo.user;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;


public record AuthenticationRequest (
        @NotBlank(message="adUsername or email is mandatory")
        String adUsernameOrEmail,
        @Size(min=8,message = "Password should be 8 characters long minimum")
        String password){
}
