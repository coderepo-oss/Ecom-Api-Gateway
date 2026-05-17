package com.easybuy.ApiGateway.Configurtion;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

@Configuration
public class GatewaySecurityConfig {

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
        http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .authorizeExchange(auth -> auth
                        .pathMatchers(
                                "/users/login",
                                "/users/signup",
                                "/users/forgot-password",
                                "/oauth2/**",
                                "/login/oauth2/**",
                                "/api/users/oauth/**"
                        ).permitAll()
                        .anyExchange().permitAll()
                );

        return http.build();
    }
}
