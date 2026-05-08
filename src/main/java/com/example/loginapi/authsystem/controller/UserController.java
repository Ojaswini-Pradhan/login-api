package com.example.loginapi.authsystem.controller;

import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class UserController {

	@GetMapping("/profile")
	public String fetchAuth() {
		return SecurityContextHolder.getContext().getAuthentication().getName();
	}
}
