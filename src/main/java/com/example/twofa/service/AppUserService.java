package com.example.twofa.service;

import com.example.twofa.model.AppUser;
import com.example.twofa.repo.UserRepository;

import org.jboss.aerogear.security.otp.Totp;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Arrays;
import java.util.Collection;
import java.util.stream.Collectors;

@Service
public class AppUserService implements UserDetailsService {

	private final UserRepository repo;
	private final PasswordEncoder encoder;

	public AppUserService(UserRepository repo, PasswordEncoder encoder) {
		this.repo = repo;
		this.encoder = encoder;
	}

	@Transactional
	public AppUser register(String username, String rawPassword) {
		AppUser user = new AppUser();
		user.setUsername(username);
		user.setPassword(encoder.encode(rawPassword));
		// 2FA disabled by default; enable after QR is set up
		return repo.save(user);
	}

	public void enable2FA(AppUser u, String secret) {
		u.setTotpSecret(secret);
		u.setUsing2FA(true);
		repo.save(u);
	}

	public AppUser findByUsername(String username) {
		return repo.findByUsername(username).orElse(null);
	}

	@Override
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		AppUser u = repo.findByUsername(username).orElseThrow(() -> new UsernameNotFoundException("Not found"));
		Collection<? extends GrantedAuthority> auth = Arrays.stream(u.getRoles().split(",")).map(String::trim)
				.map(SimpleGrantedAuthority::new).collect(Collectors.toSet());
		return new User(u.getUsername(), u.getPassword(), auth);
	}

	public boolean verifyCode(AppUser user, String code) {
		if (user == null || user.getTotpSecret() == null) {
			return false;
		}
		try {
			Totp totp = new Totp(user.getTotpSecret());
			return totp.verify(code);
		} catch (Exception e) {
			return false;
		}
	}

}
