package com.test.project.service;

import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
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

    @Value("${app.frontend.reset-url:http://localhost:3000/reset-password?token=}")
    private String frontendResetUrl;

    @Value("${spring.mail.username:}")
    private String mailFrom; // used for message.setFrom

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

    public AuthResponse forgotPassword(String emailRaw) {
        String email = normEmail(emailRaw);
        if (isBlank(email) || !isEmailFormat(email)) {
            return new AuthResponse("Invalid email format", 0);
        }

        Optional<User> userOpt = userRepo.findByEmail(email);
        if (userOpt.isEmpty()) {
            // Don't reveal existence
            return new AuthResponse("If this email exists in our system, a reset link has been sent", 0);
        }

        User user = userOpt.get();
        String token = UUID.randomUUID().toString();
        PasswordResetToken prt = new PasswordResetToken();
        prt.setToken(token);
        prt.setUser(user);
        prt.setExpiresAt(Instant.now().plus(30, ChronoUnit.MINUTES));
        passwordResetTokenRepo.save(prt);

        try {
            SimpleMailMessage message = new SimpleMailMessage();
            // Use configured Gmail as From
            String fromAddress = StringUtils.hasText(mailFrom) ? ("MOSSAE'A <" + mailFrom + ">") : "MOSSAE'A <no-reply@mossea.local>";
            message.setFrom(fromAddress);
            message.setTo(email);
            message.setSubject("Password Reset Request - MOSSAE'A");
            message.setText(
                    "You requested a password reset for your MOSSAE'A account.\n\n" +
                            "Click the link below to reset your password:\n\n" +
                            frontendResetUrl + token + "\n\n" +
                            "This link will expire in 30 minutes.\n\n" +
                            "If you didn't request this reset, please ignore this email.\n\n" +
                            "Thank you,\n" +
                            "The MOSSAE'A Team"
            );

            emailSender.send(message);
            System.out.println("Password reset email sent to: " + email);
            return new AuthResponse("Password reset link sent to your email", 0);
        } catch (Exception e) {
            // Log full detail for debugging
            System.err.println("Failed to send email to: " + email);
            e.printStackTrace();

            // For testing you can uncomment to surface the error:
            // return new AuthResponse("Email send failed: " + e.getMessage(), 0);

            return new AuthResponse("If this email exists in our system, a reset link has been sent", 0);
        }
    }

    public AuthResponse resetPassword(ResetPasswordRequest req) {
        String token = norm(req.getToken());
        String newPassword = norm(req.getNewPassword());

        if (isBlank(token) || isBlank(newPassword)) {
            return new AuthResponse("Token and new password are required", 0);
        }
        if (!isStrongPassword(newPassword)) {
            return new AuthResponse("Password must include uppercase, lowercase, digit, special and be at least 8 characters", 0);
        }

        Optional<PasswordResetToken> tokenOpt = passwordResetTokenRepo.findByToken(token);
        if (tokenOpt.isEmpty()) {
            return new AuthResponse("Invalid or expired token", 0);
        }

        PasswordResetToken prt = tokenOpt.get();
        if (prt.isUsed() || prt.getExpiresAt().isBefore(Instant.now())) {
            return new AuthResponse("Invalid or expired token", 0);
        }

        User user = prt.getUser();
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepo.save(user);

        prt.setUsed(true);
        passwordResetTokenRepo.save(prt);

        return new AuthResponse("Password has been reset successfully", 0);
    }
}
