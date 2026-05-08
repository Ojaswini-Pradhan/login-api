package com.example.loginapi.authsystem.security;

import java.io.IOException;
import java.util.List;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import com.example.loginapi.authsystem.entity.User;
import com.example.loginapi.authsystem.repository.UserRepository;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class JwtFilter extends OncePerRequestFilter {
	private JwtUtils jwtUtils;
	private UserRepository repo;

	public JwtFilter(JwtUtils jwtUtils, UserRepository repo) {
		this.jwtUtils = jwtUtils;
		this.repo = repo;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		String authHeader = request.getHeader("Authorization");

		if (authHeader != null && authHeader.startsWith("Bearer ")) {

			String token = authHeader.substring(7);

			if (jwtUtils.validateToken(token)) {

				String email = jwtUtils.extractEmail(token);

				User temp = repo.findByEmail(email).orElse(null);

				if (temp != null) {

					UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(temp.getEmail(),
							null, List.of(new SimpleGrantedAuthority("ROLE_" + temp.getRoles())));

					SecurityContextHolder.getContext().setAuthentication(auth);
				}
			}

			filterChain.doFilter(request, response);
		}
	}
}
