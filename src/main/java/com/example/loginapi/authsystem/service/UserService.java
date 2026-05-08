package com.example.loginapi.authsystem.service;

import java.util.List;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.example.loginapi.authsystem.entity.User;
import com.example.loginapi.authsystem.repository.UserRepository;
import com.example.loginapi.authsystem.security.JwtUtils;

@Service
public class UserService {
	private UserRepository repo;
	private PasswordEncoder encoder;
	private JwtUtils jwtUtils;

	public UserService(UserRepository repo, PasswordEncoder encoder, JwtUtils jwtUtils) {
		this.repo = repo;
		this.encoder = encoder;
		this.jwtUtils = jwtUtils;
	}

	// SignUp flow
	public User registerUser(User user) {
		String email = user.getEmail();
		if (repo.findByEmail(email).isPresent()) {
			throw new RuntimeException("User already exists");
		}
		user.setPassword(encoder.encode(user.getPassword()));
		user.setRoles("USER");
		repo.save(user);
		return user;
	}

	// Login flow
	public String loginUser(User user) {
		String email = user.getEmail();
		User temp = repo.findByEmail(email).orElseThrow(() -> new RuntimeException("Invalid Credentials"));
		String hashPass = temp.getPassword();
		String password = user.getPassword();
		boolean match = encoder.matches(password, hashPass);
		if (match) {
			UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(temp.getEmail(), null,
					List.of(new SimpleGrantedAuthority("ROLE_" + temp.getRoles())));
			SecurityContextHolder.getContext().setAuthentication(auth);
			return jwtUtils.generateToken(temp.getEmail(), temp.getRoles());
		} else {
			throw new RuntimeException("Password incorrect");
		}
	}
}

