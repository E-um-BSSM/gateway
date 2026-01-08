package eum.gateway.config;

import eum.gateway.handler.OAuth2SuccessHandler;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final OAuth2SuccessHandler oAuth2SuccessHandler;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)) // 세션을 사용하지 않도록 설정
            .csrf(csrf -> csrf.disable())
            .authorizeHttpRequests(authorize -> authorize
                // 홈페이지, 리소스, 그리고 모든 로그인 관련 경로는 인증 없이 접근 허용
                .requestMatchers("/", "/login.html", "/error", "/css/**", "/js/**", "/images/**",
                                 "/user-api/login", "/oauth2/**").permitAll()
                // 나머지 모든 주소는 인증 필요
                .anyRequest().authenticated()
            )
            .oauth2Login(oauth2 -> oauth2
                .successHandler(oAuth2SuccessHandler) // 로그인 성공 시 JWT를 생성하는 핸들러 연결
            );
            // JwtAuthenticationFilter는 GlobalFilter이므로 여기에 직접 추가할 필요 없이 자동으로 적용됩니다.
        return http.build();
    }
}
