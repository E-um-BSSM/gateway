package eum.gateway.handler;

import eum.gateway.util.JwtUtil;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class OAuth2SuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    private final JwtUtil jwtUtil;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException, ServletException {
        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();

        // OAuth2 공급자로부터 받은 사용자 정보를 바탕으로 JWT 생성
        // BSSM OAuth의 경우 'sub', 'email' 등의 클레임이 있을 수 있습니다.
        // 여기서는 'sub'를 userId로, 'email'을 email로 가정합니다.
        String userId = oAuth2User.getAttribute("sub");
        String email = oAuth2User.getAttribute("email");

        String accessToken = jwtUtil.generateAccessToken(userId, email);
        String refreshToken = jwtUtil.generateRefreshToken(userId);

        // 프론트엔드로 리다이렉트할 URL을 만듭니다.
        // 토큰을 URL 파라미터로 전달합니다.
        String targetUrl = UriComponentsBuilder.fromUriString("http://your-frontend-url/login/success") // <-- 반드시 실제 프론트엔드 URL로 변경하세요!
                .queryParam("accessToken", accessToken)
                .queryParam("refreshToken", refreshToken)
                .build().toUriString();

        getRedirectStrategy().sendRedirect(request, response, targetUrl);
    }
}
