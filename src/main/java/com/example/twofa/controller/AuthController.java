package com.example.twofa.controller;

import com.example.twofa.model.AppUser;
import com.example.twofa.service.AppUserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.NotBlank;
import org.jboss.aerogear.security.otp.api.Base32;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@Validated
public class AuthController {

	private final AppUserService users;

	public AuthController(AppUserService users) {
		this.users = users;
	}

	@GetMapping("/login")
	public String login() {
		return "login";
	}

	@GetMapping("/register")
	public String register(Model model) {
		model.addAttribute("username", "");
		return "register";
	}

	@PostMapping("/register")
	public String doRegister(@RequestParam @NotBlank String username, @RequestParam @NotBlank String password,
			Model model) {
		if (users.findByUsername(username) != null) {
			model.addAttribute("error", "Username already exists");
			return "register";
		}
		AppUser u = users.register(username, password);
		// Generate a secret to allow immediate 2FA setup (optional)
		String secret = Base32.random();
		users.enable2FA(u, secret);
		model.addAttribute("username", u.getUsername());
		model.addAttribute("secret", secret);
		model.addAttribute("issuer", "Demo2FA");
		return "post-register";
	}

	@GetMapping("/")
	public String home(Model model, HttpServletRequest request) {
		model.addAttribute("user", request.getUserPrincipal());
		return "home";
	}

}
