package com.aman.securitydemo.token;

import com.aman.securitydemo.exception.OperationNotPermittedException;
import com.aman.securitydemo.security.JwtTokenService;
import com.aman.securitydemo.user.User;
import com.aman.securitydemo.user.UserRepository;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private final RefreshTokenRepository repo;
    private final JwtTokenService jwtTokenService;
    private final UserRepository userRepo;

    public void save(String jwtToken) {

        String email = jwtTokenService.getUsernameFromToken(jwtToken);

        User user = userRepo.findByEmail(email)
                .orElseThrow(() -> new EntityNotFoundException("User not found."));

        if (user.isAccountLocked() || !user.isEnabled()) {
            throw new OperationNotPermittedException("User locked or disabled.");
        }
        String hashed = hash(jwtToken);
        RefreshToken refreshToken = RefreshToken.builder()
                .hashedToken(hashed)
                .createdAt(Instant.now())
                .expiresAt(jwtTokenService.getTokenExpired(jwtToken))   // your method
                .user(user)
                .build();
        repo.save(refreshToken);
    }

    public String isValid(String jwtToken) {
        String hashed = hash(jwtToken);

        RefreshToken token = repo.findByHashedToken(hashed)
                .orElseThrow(() -> new OperationNotPermittedException("Refresh token not found or expired"));
        if (token.getExpiresAt().isBefore(Instant.now())) {
            repo.delete(token); // remove expired token
            throw new OperationNotPermittedException("Refresh token expired");
        }

        return token.getId();
    }
    public void update(String id,String jwtToken){
        RefreshToken token=repo.findById(id).orElseThrow(
                ()-> new EntityNotFoundException("token not found.")
        );
        token.setHashedToken(hash(jwtToken));
        token.setExpiresAt(jwtTokenService.getTokenExpired(jwtToken));
        repo.save(token);
    }

    private String hash(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(hashed);
        } catch (Exception e) {
            throw new RuntimeException("Error hashing token", e);
        }
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public User getUserByTokenId(String tokenId) {
        return repo.findById(tokenId)
                .orElseThrow(()-> new EntityNotFoundException("Entity not found"))
                .getUser();
    }
}
