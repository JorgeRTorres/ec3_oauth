package com.idat.ec1_Jorgetorres.service;


import com.idat.ec1_Jorgetorres.model.Role;
import com.idat.ec1_Jorgetorres.model.User;
import com.idat.ec1_Jorgetorres.repository.RoleRepository;
import com.idat.ec1_Jorgetorres.repository.UserRepository;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import java.util.*;

@Service
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) {
        OAuth2User oauth2User = super.loadUser(userRequest);

        // Extrae atributos
        Map<String, Object> attributes = oauth2User.getAttributes();
        String username = (String) attributes.get("login"); // github
        if (username == null) {
            username = (String) attributes.get("email"); // google fallback
        }
        if (username == null) {
            username = userRequest.getClientRegistration().getRegistrationId() + "_" + UUID.randomUUID();
        }

        // Buscar o crear usuario local

        final String finalUsername = username;

        User user = userRepository.findByUsername(finalUsername).orElseGet(() -> {
            User newUser = new User();
            newUser.setUsername(finalUsername);
            // dejar password vacío o random, no se usará
            newUser.setPassword("OAUTH2_USER");
            Role userRole = roleRepository.findByName("USER")
                    .orElseGet(() -> roleRepository.save(new Role(null, "USER")));
            newUser.getRoles().add(userRole);
            return userRepository.save(newUser);
        });

        // Construir autoridades
        List<SimpleGrantedAuthority> authorities = user.getRoles().stream()
                .map(r -> new SimpleGrantedAuthority("ROLE_" + r.getName()))
                .toList();

        return new org.springframework.security.oauth2.core.user.DefaultOAuth2User(
                authorities,
                attributes,
                "login" // username attribute key (github uses 'login')
        );
    }
}
