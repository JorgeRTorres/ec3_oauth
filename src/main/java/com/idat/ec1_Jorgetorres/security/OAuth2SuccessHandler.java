package com.idat.ec1_Jorgetorres.security;

import com.idat.ec1_Jorgetorres.model.User;
import com.idat.ec1_Jorgetorres.repository.UserRepository;
import com.idat.ec1_Jorgetorres.service.JwtService;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.stream.Collectors;

@Component
public class OAuth2SuccessHandler implements AuthenticationSuccessHandler {

    private final JwtService jwtService;
    private final UserRepository userRepository;

    public OAuth2SuccessHandler(JwtService jwtService, UserRepository userRepository) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException {

        org.springframework.security.oauth2.core.user.OAuth2User oauthUser =
                (org.springframework.security.oauth2.core.user.OAuth2User) authentication.getPrincipal();

        String username = (String) oauthUser.getAttribute("login");
        if (username == null) username = (String) oauthUser.getAttribute("email");

        User user = userRepository.findByUsername(username).orElseThrow();

        var roles = user.getRoles().stream().map(r -> r.getName()).collect(Collectors.toList());
        String token = jwtService.generateToken(user.getUsername(), roles);

        response.setContentType("application/json");
        String json = "{\"token\":\"" + token + "\"}";
        response.getWriter().write(json);
        response.getWriter().flush();
    }
}
