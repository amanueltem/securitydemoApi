package com.aman.securitydemo.user;

import com.aman.securitydemo.token.CookieService;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.UUID;
@RestController
@RequiredArgsConstructor
@RequestMapping(value = "/users",produces = MediaType.APPLICATION_JSON_VALUE)
public class UserController {
    private final UserService service;
    @PostMapping("/register")
    @Operation(summary = "Register user ", operationId = "usersRegister")
    public ResponseEntity<UUID> registerUser(@Valid @RequestBody RegistrationRequestExternal request) {
        return ResponseEntity.ok(service.registerUser(request));
    }
    @PostMapping("/login")
    public ResponseEntity<?> login( HttpServletResponse response
                                    ,@Valid @RequestBody AuthenticationRequest request) {
        service.login(response,request);
        return ResponseEntity.ok().build();
    }
    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletResponse response) {
        service.logout(response);
        return ResponseEntity.ok().build();
    }
}