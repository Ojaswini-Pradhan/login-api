package com.example.loginapi.authsystem.security;

import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

@Component
public class JwtUtils {
	@Value("${app.jwt.secret}")
	private String secretkey;

	public String generateToken(String email, String role) {
		Map<String, Object> claims = new HashMap<>();
		claims.put("role", role);
		return Jwts.builder().setClaims(claims).setSubject(email).setIssuedAt(new Date(System.currentTimeMillis()))
				.setExpiration(new Date(System.currentTimeMillis() + 1000 * 60 * 60))
				.signWith(Keys.hmacShaKeyFor(secretkey.getBytes()), SignatureAlgorithm.HS256).compact();
	}

	public String extractEmail(String token) {
		return Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(secretkey.getBytes())).build()
				.parseClaimsJws(token).getBody().getSubject();
	}

	public boolean validateToken(String token) {

		try {

			Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(secretkey.getBytes())).build().parseClaimsJws(token);

			return true;

		} catch (Exception e) {
			return false;
		}
	}
}
