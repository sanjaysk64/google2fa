package com.example.twofa.controller;

import com.example.twofa.model.AppUser;
import com.example.twofa.service.AppUserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jboss.aerogear.security.otp.Totp;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.common.BitMatrix;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;

@Controller
public class TwoFaController {

	private final AppUserService users;

	public TwoFaController(AppUserService users) {
		this.users = users;
	}

	@GetMapping("/2fa")
	public String twofaPage(HttpServletRequest request, Model model) {
		String username = (String) request.getSession().getAttribute("PENDING_2FA_USER");
		if (username == null)
			return "redirect:/login";
		AppUser u = users.findByUsername(username);
		model.addAttribute("username", username);
		model.addAttribute("using2FA", u != null && u.isUsing2FA());
		return "2fa";
	}

	@PostMapping("/2fa/verify")
	public String verifyCode(@RequestParam String code, HttpServletRequest request, Model model) {
		String username = (String) request.getSession().getAttribute("PENDING_2FA_USER");
		if (username == null)
			return "redirect:/login";

		AppUser u = users.findByUsername(username);
		if (u == null || u.getTotpSecret() == null) {
			model.addAttribute("error", "2FA not configured for user.");
			return "2fa";
		}
		Totp totp = new Totp(u.getTotpSecret());
		if (totp.verify(code)) {
			return "redirect:/2fa/verified"; // ✅ fixed
		} else {
			model.addAttribute("error", "Invalid or expired code. Try again.");
			return "2fa";
		}
	}
	@GetMapping("/2fa/verified")
	public String verified(Model model) {
	    model.addAttribute("message", "Two-Factor Authentication Successful!");
	    return "2fa-success"; // this will render templates/2fa-success.html
	}

	// Serve a QR code that can be scanned by Google Authenticator, 1Password, etc.
	@GetMapping(value = "/qr/{username}", produces = MediaType.IMAGE_PNG_VALUE)
	@ResponseBody
	public byte[] qr(@PathVariable String username, @RequestParam(defaultValue = "Demo2FA") String issuer)
			throws IOException {
		AppUser u = users.findByUsername(username);
		if (u == null || u.getTotpSecret() == null)
			return new byte[0];
		String otpAuth = String.format("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30", issuer, username,
				u.getTotpSecret(), issuer);
		try {
			return generateQrPng(otpAuth, 256, 256);
		} catch (WriterException e) {
			return new byte[0];
		}
	}

	private byte[] generateQrPng(String text, int width, int height) throws IOException, WriterException {
		QRCodeWriter qrCodeWriter = new QRCodeWriter();
		BitMatrix bitMatrix = qrCodeWriter.encode(text, BarcodeFormat.QR_CODE, width, height);
		BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
		for (int x = 0; x < width; x++) {
			for (int y = 0; y < height; y++) {
				image.setRGB(x, y, (bitMatrix.get(x, y) ? 0x000000 : 0xFFFFFF));
			}
		}
		java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
		ImageIO.write(image, "png", baos);
		return baos.toByteArray();
	}
}
