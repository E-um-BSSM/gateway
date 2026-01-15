package eum.gateway.handler;

import eum.gateway.util.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.security.web.server.authentication.ServerAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

import java.net.URI;

@Component
@RequiredArgsConstructor
public class OAuth2SuccessHandler implements ServerAuthenticationSuccessHandler {

    private final JwtUtil jwtUtil;
    private final WebClient webClient;

    @Override
    public Mono<Void> onAuthenticationSuccess(WebFilterExchange webFilterExchange, Authentication authentication) {
        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();

        // OAuth2 공급자로부터 받은 사용자 정보
        // BSM OAuth2 사양에 맞춰 어트리뷰트 명칭 확인 필요
        String bsmId = String.valueOf(oAuth2User.getAttribute("code")); // BSM의 경우 'code'가 고유 ID인 경우가 많음
        String email = oAuth2User.getAttribute("email");
        String name = oAuth2User.getAttribute("nickname");

        // User 서비스에 유저 정보 동기화 요청
        return webClient.post()
                .uri("https://user-232546968558.asia-northeast3.run.app/sync/bsm")
                .bodyValue(new BsmUserSyncRequest(bsmId, email, name))
                .retrieve()
                .bodyToMono(Object.class)
                .flatMap(syncResult -> {
                    // 동기화 완료 후 JWT 생성
                    String accessToken = jwtUtil.generateAccessToken(bsmId, email);
                    String refreshToken = jwtUtil.generateRefreshToken(bsmId);

                    // 프론트엔드로 리다이렉트할 URL을 만듭니다.
                    String targetUrl = UriComponentsBuilder.fromUriString("http://your-frontend-url/login/success")
                            .queryParam("accessToken", accessToken)
                            .queryParam("refreshToken", refreshToken)
                            .build().toUriString();

                    webFilterExchange.getExchange().getResponse().setStatusCode(HttpStatus.FOUND);
                    webFilterExchange.getExchange().getResponse().getHeaders().setLocation(URI.create(targetUrl));

                    return webFilterExchange.getExchange().getResponse().setComplete();
                });
    }
}
