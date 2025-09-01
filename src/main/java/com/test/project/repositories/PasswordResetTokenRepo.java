package com.test.project.repositories;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import com.test.project.model.PasswordResetToken;

public interface PasswordResetTokenRepo extends JpaRepository<PasswordResetToken, Long> {
    Optional<PasswordResetToken> findByToken(String token);
}
