package com.example.twofa.config;

import com.example.twofa.model.AppUser;
import com.example.twofa.repo.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Configuration
public class SecurityConfig {

	private final UserRepository userRepository;
	private final org.springframework.security.core.userdetails.UserDetailsService userDetailsService;

	public SecurityConfig(UserRepository userRepository,
			org.springframework.security.core.userdetails.UserDetailsService userDetailsService) {
		this.userRepository = userRepository;
		this.userDetailsService = userDetailsService;
	}

	@Bean
	public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
		http.authorizeHttpRequests(
				auth -> auth.requestMatchers("/css/**", "/register", "/qr/**", "/login", "/h2-console/**").permitAll()
						.requestMatchers("/2fa", "/2fa/verify").permitAll().anyRequest().authenticated())
				.formLogin(form -> form.loginPage("/login").successHandler(twoFactorSuccessHandler()).permitAll())
				.logout(logout -> logout.logoutSuccessUrl("/login?logout").permitAll())
				.csrf(csrf -> csrf.ignoringRequestMatchers("/h2-console/**"))
				.headers(h -> h.frameOptions(f -> f.disable())); // H2 console

		// Filter to block access until 2FA verified
		http.addFilterAfter(new TwoFaEnforcementFilter(userRepository, userDetailsService),
				UsernamePasswordAuthenticationFilter.class);

		return http.build();
	}

	@Bean
	public AuthenticationSuccessHandler twoFactorSuccessHandler() {
		return (request, response, authentication) -> {
			String username = authentication.getName();
			AppUser u = userRepository.findByUsername(username).orElse(null);
			if (u != null && u.isUsing2FA()) {
				// mark session as pending 2fa
				request.getSession().setAttribute("PENDING_2FA_USER", username);
				// clear auth until 2FA done
				SecurityContextHolder.clearContext();
				response.sendRedirect("/2fa");
			} else {
				response.sendRedirect("/");
			}
		};
	}

	static class TwoFaEnforcementFilter extends OncePerRequestFilter {
		private final UserRepository userRepository;
		private final org.springframework.security.core.userdetails.UserDetailsService userDetailsService;

		public TwoFaEnforcementFilter(UserRepository userRepository,
				org.springframework.security.core.userdetails.UserDetailsService userDetailsService) {
			this.userRepository = userRepository;
			this.userDetailsService = userDetailsService;
		}

		@Override
		protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
				FilterChain filterChain) throws ServletException, IOException {

			Object pending = request.getSession().getAttribute("PENDING_2FA_USER");
			String path = request.getRequestURI();
			boolean on2faPath = path.startsWith("/2fa");

			if (pending != null && !on2faPath) {
				response.sendRedirect("/2fa");
				return;
			}

			// If coming from successful 2FA verification we set full auth
			if ("/2fa/verified".equals(path)) {
				String username = (String) request.getSession().getAttribute("PENDING_2FA_USER");
				if (username != null) {
					UserDetails ud = userDetailsService.loadUserByUsername(username);
					Authentication fullAuth = UsernamePasswordAuthenticationToken.authenticated(ud, ud.getPassword(),
							ud.getAuthorities());
					SecurityContextHolder.getContext().setAuthentication(fullAuth);
					request.getSession().removeAttribute("PENDING_2FA_USER");
					response.sendRedirect("/");
					return;
				}
			}

			filterChain.doFilter(request, response);
		}
	}
}
