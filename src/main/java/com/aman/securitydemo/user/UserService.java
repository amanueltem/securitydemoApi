package com.aman.securitydemo.user;

import com.aman.securitydemo.security.JwtTokenService;
import com.aman.securitydemo.token.CookieService;
import com.aman.securitydemo.token.RefreshTokenService;
import jakarta.persistence.EntityNotFoundException;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
@Transactional
public class UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService jwtTokenService;
    private final AuthenticationManager authenticationManager;
    private final RefreshTokenService refreshTokenService;
    private final CookieService cookieService;

    public UUID registerUser(RegistrationRequestExternal request) {

        if (userRepository.findByEmail(request.email()).isPresent()) {
            throw new RuntimeException("Email '" + request.email() + "' is already registered");
        }

        Role userRole = roleRepository.findByName("USER")
                .orElseThrow(() ->  new EntityNotFoundException("Role not found"));

        User user = User.builder()
                .fullName(request.fullName())
                .email(request.email())
                .password(passwordEncoder.encode(request.password()))
                .enabled(true)
                .accountLocked(false)
                .createdAt(LocalDateTime.now())
                .roles(new ArrayList<>())
                .build();

        user.getRoles().add(userRole);
        return userRepository.save(user).getId();
    }

    public void login(HttpServletResponse response,AuthenticationRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.adUsernameOrEmail(), request.password())
        );

        SecurityContextHolder.getContext().setAuthentication(authentication);
        User user = (User) authentication.getPrincipal();

        String accessToken = jwtTokenService.generateAccessToken(user);
        String refreshToken = jwtTokenService.generateRefreshToken(user);
        refreshTokenService.save(refreshToken);
        cookieService.setTokenCookies(response,accessToken, refreshToken);
    }
    public void logout(HttpServletResponse response){
        cookieService.setTokenCookies(response,"","");
    }
    public List<User> allUsers(){
        return  userRepository.findAll();
    }
}