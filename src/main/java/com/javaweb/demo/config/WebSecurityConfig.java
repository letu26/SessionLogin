package com.javaweb.demo.config;

import lombok.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

import static org.springframework.http.HttpMethod.*;

@Configuration
@EnableWebSecurity

public class WebSecurityConfig {
    @Bean
    public SecurityFilterChain  securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/login",
                                "/api/register"
                        ).permitAll()

                        .requestMatchers(
                                GET,"/api/products/**"
                        ).hasAnyRole("USER", "ADMIN")

                        .requestMatchers(POST, "/api/products/**").hasAnyRole("ADMIN")
                        .requestMatchers(PUT, "/api/products/**").hasAnyRole("ADMIN")
                        .requestMatchers(DELETE, "/api/products/**").hasAnyRole("ADMIN")
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginProcessingUrl("/api/login") // endpoint login
                        .usernameParameter("username")       // field username
                        .passwordParameter("password")          // field password
                        .successHandler((request, response, authentication) -> {
                            response.setStatus(200);
                            response.getWriter().write("success");
                        })
                        .failureHandler((request, response, exception) -> {
                            response.setStatus(401);
                            response.getWriter().write("failure");
                        })
                        .permitAll()
                )

                .logout(logout -> logout
                        .logoutUrl("/api/logout")
                        .invalidateHttpSession(true)
                        .deleteCookies("JSESSIONID")
                        .logoutSuccessHandler((request, response, authentication) -> {
                            response.setStatus(200);
                        })
                )

                .sessionManagement(session -> session
                        .maximumSessions(1)   // 1 user chỉ login 1 nơi
                );
        return http.build();
    }
}
