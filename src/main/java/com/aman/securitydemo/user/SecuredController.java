package com.aman.securitydemo.user;

import io.swagger.v3.oas.annotations.Operation;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping(value = "/secure", produces = MediaType.APPLICATION_JSON_VALUE)
@RequiredArgsConstructor
public class SecuredController {
    private final UserService userService;
    @GetMapping("/all")
    @Operation(summary = "find all users", operationId = "findAll")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<@NonNull List<User>> findAll(){
        return ResponseEntity.ok(userService.allUsers());
    }
    @GetMapping("/hello")
    @Operation(summary = "response test", operationId = "responseTest")
    public  ResponseEntity<@NonNull  String> responseTest(){
        return ResponseEntity.ok("Hello user");
    }
    @GetMapping("/me")
    @Operation(summary = "the logged in user info", operationId = "findMe")
    public ResponseEntity<@NonNull  UserResponse> findMe(Authentication principal){
        User user=(User)principal.getPrincipal();
        assert user != null;
        UserResponse userResponse=new UserResponse(user.getFullName(),
                user.getEmail(),
                user.getRoles().stream().map(Role::getName).toList());
        return  ResponseEntity.ok(userResponse);
    }
}
