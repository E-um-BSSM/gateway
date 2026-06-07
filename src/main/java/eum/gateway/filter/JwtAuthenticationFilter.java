package eum.gateway.filter;

import eum.gateway.util.JwtUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;

@Component
@Slf4j
public class JwtAuthenticationFilter implements WebFilter, Ordered {

    private static final String LOCAL_ORIGIN = "http://localhost:5173";
    private static final String LOCAL_IP_ORIGIN = "http://127.0.0.1:5173";

    private final JwtUtil jwtUtil;

    @Value("#{'${app.cors.allowed-origins:http://localhost:5173,http://127.0.0.1:5173}'.split(',')}")
    private List<String> allowedOrigins;

    public JwtAuthenticationFilter(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();

        if (HttpMethod.OPTIONS.equals(request.getMethod())) {
            return chain.filter(exchange);
        }

        // Skip validation for public paths
        final List<String> publicPaths = List.of(
                "/auth", "/login.html", "/favicon.ico", "/error", "/css", "/js", "/images", "/login", "/oauth2"
        );
        if (request.getURI().getPath().equals("/")
                || publicPaths.stream().anyMatch(p -> request.getURI().getPath().startsWith(p))) {
            return chain.filter(exchange);
        }

        String authorizationHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);

        // Check if header is valid "Bearer " token
        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            return chain.filter(exchange);
        }

        String token = authorizationHeader.substring(7);

        // Validate the token — reject with 401 if invalid
        if (!jwtUtil.validateToken(token) || !jwtUtil.isAccessToken(token)) {
            log.warn("Invalid JWT access token for path={}", request.getURI().getPath());
            return unauthorized(exchange);
        }

        String userId = jwtUtil.getUserIdFromToken(token);
        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(userId, token, AuthorityUtils.NO_AUTHORITIES);
        authentication.setDetails(request.getURI().getPath());
        return chain.filter(exchange)
                .contextWrite(ReactiveSecurityContextHolder.withAuthentication(authentication));
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange) {
        ServerHttpRequest request = exchange.getRequest();
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);

        String origin = request.getHeaders().getOrigin();
        if (origin != null && isAllowedOrigin(origin)) {
            HttpHeaders headers = response.getHeaders();
            headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
            headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, "GET,POST,PATCH,PUT,DELETE,OPTIONS");
            headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type,Authorization");
        }

        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body = "{\"message\":\"Invalid or expired access token\"}".getBytes();
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }

    private boolean isAllowedOrigin(String origin) {
        if (LOCAL_ORIGIN.equals(origin) || LOCAL_IP_ORIGIN.equals(origin)) {
            return true;
        }
        return allowedOrigins.stream()
                .filter(o -> o != null && !o.isBlank())
                .anyMatch(origin::equals);
    }

    @Override
    public int getOrder() {
        return -100;
    }
}
