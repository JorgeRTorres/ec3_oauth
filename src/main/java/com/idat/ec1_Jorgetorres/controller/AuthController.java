package com.idat.ec1_Jorgetorres.controller;

import com.idat.ec1_Jorgetorres.model.Role;
import com.idat.ec1_Jorgetorres.model.User;
import com.idat.ec1_Jorgetorres.repository.RoleRepository;
import com.idat.ec1_Jorgetorres.repository.UserRepository;
import com.idat.ec1_Jorgetorres.service.JwtService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Collections;
import java.util.Optional;

@RestController
@RequestMapping("/auth")
public class AuthController {

    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private JwtService jwtService;

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody User userRequest) {

        if (userRepository.existsByUsername(userRequest.getUsername())) {
            return ResponseEntity.badRequest().body("Usuario ya existe");
        }

        // Encriptar password
        userRequest.setPassword(passwordEncoder.encode(userRequest.getPassword()));

        // Crear o buscar rol USER
        Role defaultRole = roleRepository.findByName("ROLE_USER")
                .orElseGet(() -> {
                    Role r = new Role();
                    r.setName("ROLE_USER");
                    return roleRepository.save(r);
                });

        userRequest.getRoles().add(defaultRole);

        userRepository.save(userRequest);

        return ResponseEntity.ok("Usuario registrado correctamente");
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody User userRequest) {

        Optional<User> optionalUser = userRepository.findByUsername(userRequest.getUsername());
        if (optionalUser.isEmpty()) {
            return ResponseEntity.status(401).body("Usuario no encontrado");
        }

        User user = optionalUser.get();

        // Verificar contraseña
        if (!passwordEncoder.matches(userRequest.getPassword(), user.getPassword())) {
            return ResponseEntity.status(401).body("Contraseña incorrecta");
        }

        // Generar JWT
        String token = jwtService.generateToken(user);

        return ResponseEntity.ok(Collections.singletonMap("token", token));
    }
}
