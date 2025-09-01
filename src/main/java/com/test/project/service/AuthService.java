package com.test.project.service;

import java.security.SecureRandom;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import com.test.project.dto.AuthRequest;
import com.test.project.dto.AuthResponse;
import com.test.project.dto.ResetPasswordRequest;
import com.test.project.model.PasswordResetToken;
import com.test.project.model.User;
import com.test.project.repositories.PasswordResetTokenRepo;
import com.test.project.repositories.UserRepo;

@Service
public class AuthService {

    private final UserRepo userRepo;
    private final PasswordEncoder passwordEncoder;
    private final PasswordResetTokenRepo passwordResetTokenRepo;
    private final JavaMailSender emailSender;

    // strong password regex
    private static final Pattern PASSWORD_POLICY = Pattern.compile(
            "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^\\w\\s]).{8,}$"
    );

    // from spring.mail.username
    @Value("${spring.mail.username:}")
    private String mailFrom;

    // OTP config
    private static final int OTP_LENGTH = 5; // 5 numbers or letters
    private static final String OTP_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    private static final SecureRandom RNG = new SecureRandom();

    public AuthService(UserRepo userRepo,
                       PasswordEncoder passwordEncoder,
                       PasswordResetTokenRepo passwordResetTokenRepo,
                       JavaMailSender emailSender) {
        this.userRepo = userRepo;
        this.passwordEncoder = passwordEncoder;
        this.passwordResetTokenRepo = passwordResetTokenRepo;
        this.emailSender = emailSender;
    }

    // helpers
    private String norm(String s) { return s == null ? null : s.trim(); }
    private String normEmail(String email) { return email == null ? null : email.trim().toLowerCase(); }
    private boolean isBlank(String s) { return !StringUtils.hasText(s); }
    private boolean isStrongPassword(String raw) { return raw != null && PASSWORD_POLICY.matcher(raw).matches(); }
    private boolean isEmailFormat(String email) { return email != null && email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$"); }

    private String generateOtp() {
        StringBuilder sb = new StringBuilder(OTP_LENGTH);
        for (int i = 0; i < OTP_LENGTH; i++) {
            sb.append(OTP_ALPHABET.charAt(RNG.nextInt(OTP_ALPHABET.length())));
        }
        return sb.toString(); // uppercase alphanumeric
    }

    public AuthResponse signup(AuthRequest request) {
        String email = normEmail(request.getEmail());
        String username = norm(request.getUsername());
        String password = norm(request.getPassword());

        if (isBlank(email) || isBlank(username) || isBlank(password)) {
            return new AuthResponse("Email, username, and password are required", 0);
        }
        if (!isEmailFormat(email)) {
            return new AuthResponse("Invalid email format", 0);
        }
        if (!isStrongPassword(password)) {
            return new AuthResponse("Password must include uppercase, lowercase, digit, special and be at least 8 characters", 0);
        }
        if (userRepo.findByEmail(email).isPresent()) {
            return new AuthResponse("Email already exists", 0);
        }

        User user = new User();
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(password));
        user.setUsername(username);
        user.setCoins(200);
        userRepo.save(user);

        return new AuthResponse("Signup successful", user.getCoins());
    }

    public AuthResponse login(AuthRequest request) {
        String email = normEmail(request.getEmail());
        String password = norm(request.getPassword());

        if (isBlank(email) || isBlank(password)) {
            return new AuthResponse(0, "Email and password must not be empty", 0);
        }

        Optional<User> userOpt = userRepo.findByEmail(email);
        if (userOpt.isEmpty()) {
            return new AuthResponse(0, "Invalid credentials", 0);
        }

        User user = userOpt.get();
        if (!passwordEncoder.matches(password, user.getPassword())) {
            return new AuthResponse(0, "Invalid credentials", 0);
        }

        // ✅ Only reward once per day
        LocalDate today = LocalDate.now(ZoneId.systemDefault());
        if (user.getLastLoginRewardDate() == null || !user.getLastLoginRewardDate().isEqual(today)) {
            user.setCoins(user.getCoins() + 50);
            user.setLastLoginRewardDate(today);
        }

        userRepo.save(user);
        return new AuthResponse(user.getId(), "Login successful", user.getCoins());
    }

    /**
     * Sends a 5-char OTP to the user's email. Stores it in PasswordResetToken.token,
     * expires in 30 minutes, not used.
     */
    public AuthResponse forgotPassword(String emailRaw) {
        String email = normEmail(emailRaw);
        if (isBlank(email) || !isEmailFormat(email)) {
            return new AuthResponse("Invalid email format", 0);
        }

        Optional<User> userOpt = userRepo.findByEmail(email);
        if (userOpt.isEmpty()) {
            // Don't reveal existence
            return new AuthResponse("If this email exists in our system, an OTP has been sent", 0);
        }

        User user = userOpt.get();

        // Create OTP (5 alphanumeric, uppercase)
        String otp = generateOtp();

        // Save token entity (reuse table)
        PasswordResetToken prt = new PasswordResetToken();
        prt.setToken(otp); // store OTP
        prt.setUser(user);
        prt.setExpiresAt(Instant.now().plus(30, ChronoUnit.MINUTES));
        prt.setUsed(false);
        passwordResetTokenRepo.save(prt);

        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(mailFrom); // raw email address
            message.setTo(email);
            message.setSubject("Your MOSSAE'A Password Reset OTP");
            message.setText(
                    "We received a request to reset your MOSSAE'A password.\n\n" +
                            "Your OTP code is: " + otp + "\n\n" +
                            "This code expires in 30 minutes.\n\n" +
                            "If you didn't request this, you can ignore this email.\n\n" +
                            "— MOSSAE'A Team"
            );

            emailSender.send(message);
            System.out.println("OTP sent to " + email + " | OTP: " + otp);
            return new AuthResponse("If this email exists in our system, an OTP has been sent", 0);
        } catch (Exception e) {
            System.err.println("Failed to send OTP to: " + email);
            e.printStackTrace();
            return new AuthResponse("If this email exists in our system, an OTP has been sent", 0);
        }
    }

    /**
     * Resets password with OTP.
     */
    public AuthResponse resetPassword(ResetPasswordRequest req) {
        String otpRaw = norm(req.getToken());
        String newPassword = norm(req.getNewPassword());

        if (isBlank(otpRaw) || isBlank(newPassword)) {
            return new AuthResponse("OTP and new password are required", 0);
        }
        if (!isStrongPassword(newPassword)) {
            return new AuthResponse("Password must include uppercase, lowercase, digit, special and be at least 8 characters", 0);
        }

        // Normalize OTP to uppercase to be case-insensitive
        String otp = otpRaw.toUpperCase();

        Optional<PasswordResetToken> tokenOpt = passwordResetTokenRepo.findByToken(otp);
        if (tokenOpt.isEmpty()) {
            return new AuthResponse("Invalid or expired OTP", 0);
        }

        PasswordResetToken prt = tokenOpt.get();
        if (prt.isUsed() || prt.getExpiresAt().isBefore(Instant.now())) {
            return new AuthResponse("Invalid or expired OTP", 0);
        }

        User user = prt.getUser();
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepo.save(user);

        prt.setUsed(true);
        passwordResetTokenRepo.save(prt);

        return new AuthResponse("Password has been reset successfully", 0);
    }
}
