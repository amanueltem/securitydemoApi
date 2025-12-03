package com.aman.securitydemo.security;
import com.aman.securitydemo.token.CookieService;
import com.aman.securitydemo.token.RefreshTokenService;
import com.aman.securitydemo.user.UserDetailsServiceImpl;
import com.aman.securitydemo.user.User;
import io.jsonwebtoken.ExpiredJwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
@Slf4j
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenService jwtTokenService;
    private final UserDetailsServiceImpl userDetailsService;
    private final RefreshTokenService refreshTokenService;
    private final CookieService cookieService;
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getServletPath();
        return path.startsWith("/users/") || path.startsWith("/ws/") || path.startsWith("/v3/api-docs")|| path.startsWith("/swagger-ui");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        if (shouldNotFilter(request)) {
            filterChain.doFilter(request, response);
            return;
        }

        String accessToken = extractTokenFromRequest(request);
        try {
            if (accessToken != null) {
                try {
                    String username = jwtTokenService.getUsernameFromToken(accessToken);
                    setAuthentication(request, username);
                    filterChain.doFilter(request, response);
                    return;
                } catch (ExpiredJwtException ex) {
                    log.info("Access token expired, attempting refresh...");
                }
            }

            // Either no access token or expired → check refresh token
            String refreshToken = extractRefreshTokenFromRequest(request);
            if (refreshToken != null) {
                try {
                    String tokenId = refreshTokenService.isValid(refreshToken);
                    User user = refreshTokenService.getUserByTokenId(tokenId);

                    String newAccessToken = jwtTokenService.generateAccessToken(user);

                    String newRefreshToken = jwtTokenService.generateRefreshToken(user);
                    refreshTokenService.update(tokenId, newRefreshToken);
                     cookieService.setTokenCookies(response,newAccessToken,newRefreshToken);
                    setAuthentication(request, user.getUsername());
                    filterChain.doFilter(request, response);
                    return;

                } catch (Exception e) {
                    log.error("Refresh token invalid: {}", e.getMessage());
                }
            }

            // No valid access or refresh token
            log.error("No valid access token or refresh token found");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"Unauthorized\",\"message\":\"Access token missing or invalid\"}");

        } catch (Exception e) {
            log.error("JWT filter exception: {}", e.getMessage());
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        }
    }

    private void setAuthentication(HttpServletRequest request, String username) {
        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);
            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
            authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(authToken);
        }
    }

    private String extractTokenFromRequest(HttpServletRequest request) {
        // Check Authorization header first
        String bearerToken = request.getHeader("Authorization");
        if (bearerToken != null && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7);
        }

        // Then check cookies
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if ("s1".equals(cookie.getName())) {
                    return cookie.getValue();
                }
            }
        }

        return null;
    }

    private String extractRefreshTokenFromRequest(HttpServletRequest request) {
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if ("s2".equals(cookie.getName())) return cookie.getValue();
            }
        }
        return null;
    }
}
