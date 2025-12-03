package com.aman.securitydemo;

import com.aman.securitydemo.user.Role;
import com.aman.securitydemo.user.RoleRepository;
import com.aman.securitydemo.user.User;
import com.aman.securitydemo.user.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@SpringBootApplication
public class SecurityDemoApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecurityDemoApplication.class, args);
    }

    @Bean
    public CommandLineRunner runner(RoleRepository roleRepository, UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            try {
                // Create roles if they don't exist
                if (roleRepository.count() == 0) {
                    Role adminRole = roleRepository.save(Role.builder().name("ADMIN").build());
                    Role userRole = roleRepository.save(Role.builder().name("USER").build());
                    System.out.println("Default roles created: ADMIN, USER");
                }

                // Create default admin if not exists
                Optional<User> existingAdmin = userRepository.findByAdUsername("amanuelt");
                                               if (existingAdmin.isEmpty()) {
                    Role adminRole = roleRepository.findByName("ADMIN")
                            .orElseThrow(() -> new RuntimeException("ADMIN role not found"));

                    User admin = User.builder()
                            .adUsername("amanuelt")
                            .email("amanuelt@dbe.com.et")
                            .password(passwordEncoder.encode("asdfasdf"))
                            .enabled(true)
                            .accountLocked(false)
                            .createdAt(LocalDateTime.now())
                            .roles(List.of(adminRole))
                            .build();

                    userRepository.save(admin);
                    System.out.println("Default admin user created: amanuelt");
                } else {
                    System.out.println("Admin user already exists: amanuelt");
                }

            } catch (Exception e) {
                System.err.println("Error during startup: " + e.getMessage());
                e.printStackTrace();
            }
        };
    }
    }