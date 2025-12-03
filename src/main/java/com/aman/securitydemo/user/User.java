package com.aman.securitydemo.user;

import java.security.Principal;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import com.aman.securitydemo.token.RefreshToken;
import jakarta.persistence.*;
import org.springframework.data.annotation.Transient;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import com.fasterxml.jackson.annotation.JsonIgnore;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Entity
@Table(name = "users")
public class User implements UserDetails, Principal {
    @Id
    @GeneratedValue
    private UUID id;
    @Column(nullable = false, unique = true)
    private String adUsername; // LDAP username (e.g., "amanuelt" or "amanuelt@dbe.com")

    @Column(nullable = false, unique = true)
    private String email;
    String fullName;
    private String password; // Not used for AD authentication, but required by UserDetails

    private boolean accountLocked;
    private boolean enabled;
    private LocalDateTime createdAt;
    private LocalDateTime lastLogin;

    private Boolean sent;
    private LocalDateTime lastMailInitiated;
    private LocalDateTime lastMailDelivered;

    @ManyToMany(fetch = FetchType.EAGER)
    private List<Role> roles;

    @Transient
    private Collection<? extends GrantedAuthority> authorities;

    @Override
    public String getName() {
        return email; // Changed from email to username for AD compatibility
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return this.roles.stream()
                .map(r -> new SimpleGrantedAuthority("ROLE_" + r.getName()))
                .collect(Collectors.toList());
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return !accountLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public String getPassword() {
        return password; // Can be empty or dummy value for AD auth
    }

    @Override
    public String getUsername() {
        return email; // Changed from email to username - this is what AD will use
    }
    @PrePersist
    public void prePersist() {
        createdAt = LocalDateTime.now();
    }


    //token relationships
    @JsonIgnore
    @OneToMany(fetch = FetchType.LAZY,mappedBy = "user",cascade = CascadeType.ALL)
    private List<RefreshToken> refreshTokens;

}