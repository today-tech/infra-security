/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.authentication.dao;

import org.jspecify.annotations.Nullable;

import java.util.Objects;
import java.util.function.Supplier;

import infra.util.Assert;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.InternalAuthenticationServiceException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.password.CompromisedPasswordChecker;
import infra.security.authentication.password.CompromisedPasswordException;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsPasswordService;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.crypto.factory.PasswordEncoderFactories;
import infra.security.crypto.password.PasswordEncoder;
import infra.util.function.SingletonSupplier;

/**
 * An {@link AuthenticationProvider} implementation that retrieves user details from a
 * {@link UserDetailsService}.
 *
 * @author Ben Alex
 * @author Rob Winch
 * @author Andrey Litvitski
 */
public class DaoAuthenticationProvider extends AbstractUserDetailsAuthenticationProvider {

  /**
   * The plaintext password used to perform
   * {@link PasswordEncoder#matches(CharSequence, String)} on when the user is not found
   * to avoid SEC-2056.
   */
  private static final String USER_NOT_FOUND_PASSWORD = "userNotFoundPassword";

  private Supplier<PasswordEncoder> passwordEncoder = SingletonSupplier
          .of(PasswordEncoderFactories::createDelegatingPasswordEncoder);

  /**
   * The password used to perform {@link PasswordEncoder#matches(CharSequence, String)}
   * on when the user is not found to avoid SEC-2056. This is necessary, because some
   * {@link PasswordEncoder} implementations will short circuit if the password is not
   * in a valid format.
   */
  private volatile @Nullable String userNotFoundEncodedPassword;

  private final UserDetailsService userDetailsService;

  private UserDetailsPasswordService userDetailsPasswordService = UserDetailsPasswordService.NOOP;

  private @Nullable CompromisedPasswordChecker compromisedPasswordChecker;

  public DaoAuthenticationProvider(UserDetailsService userDetailsService) {
    Assert.notNull(userDetailsService, "userDetailsService is required");
    this.userDetailsService = userDetailsService;
  }

  @Override
  protected void additionalAuthenticationChecks(UserDetails userDetails,
          UsernamePasswordAuthenticationToken authentication) throws AuthenticationException {
    if (authentication.getCredentials() == null) {
      this.logger.debug("Failed to authenticate since no credentials provided");
      throw new BadCredentialsException(this.messages
              .getMessage("AbstractUserDetailsAuthenticationProvider.badCredentials", "Bad credentials"));
    }
    String presentedPassword = authentication.getCredentials().toString();
    if (!this.passwordEncoder.get().matches(presentedPassword, userDetails.getPassword())) {
      this.logger.debug("Failed to authenticate since password does not match stored value");
      throw new BadCredentialsException(this.messages
              .getMessage("AbstractUserDetailsAuthenticationProvider.badCredentials", "Bad credentials"));
    }
  }

  @Override
  protected void doAfterPropertiesSet() {
    Assert.notNull(this.userDetailsService, "A UserDetailsService must be set");
  }

  @Override
  protected final UserDetails retrieveUser(String username, UsernamePasswordAuthenticationToken authentication)
          throws AuthenticationException {
    prepareTimingAttackProtection();
    try {
      UserDetails loadedUser = this.getUserDetailsService().loadUserByUsername(username);
      if (loadedUser == null) {
        throw new InternalAuthenticationServiceException(
                "UserDetailsService returned null, which is an interface contract violation");
      }
      return loadedUser;
    }
    catch (UsernameNotFoundException ex) {
      mitigateAgainstTimingAttack(authentication);
      throw ex;
    }
    catch (InternalAuthenticationServiceException ex) {
      throw ex;
    }
    catch (Exception ex) {
      throw new InternalAuthenticationServiceException(ex.getMessage(), ex);
    }
  }

  @Override
  protected Authentication createSuccessAuthentication(Object principal, Authentication authentication,
          UserDetails user) {
    Assert.notNull(authentication.getCredentials(), "Authentication.getCredentials() is required");
    String presentedPassword = authentication.getCredentials().toString();
    boolean isPasswordCompromised = this.compromisedPasswordChecker != null
            && this.compromisedPasswordChecker.check(presentedPassword).isCompromised();
    if (isPasswordCompromised) {
      throw new CompromisedPasswordException("The provided password is compromised, please change your password");
    }
    String existingEncodedPassword = user.getPassword();
    boolean upgradeEncoding = existingEncodedPassword != null
            && !Objects.equals(this.userDetailsPasswordService, UserDetailsPasswordService.NOOP)
            && this.passwordEncoder.get().upgradeEncoding(existingEncodedPassword);
    if (upgradeEncoding) {
      String newPassword = this.passwordEncoder.get().encode(presentedPassword);
      user = this.userDetailsPasswordService.updatePassword(user, newPassword);
    }
    return super.createSuccessAuthentication(principal, authentication, user);
  }

  private void prepareTimingAttackProtection() {
    if (this.userNotFoundEncodedPassword == null) {
      this.userNotFoundEncodedPassword = this.passwordEncoder.get().encode(USER_NOT_FOUND_PASSWORD);
    }
  }

  private void mitigateAgainstTimingAttack(UsernamePasswordAuthenticationToken authentication) {
    if (authentication.getCredentials() != null) {
      Assert.notNull(this.userNotFoundEncodedPassword, "userNotFoundEncodedPassword is required");
      String presentedPassword = authentication.getCredentials().toString();
      this.passwordEncoder.get().matches(presentedPassword, this.userNotFoundEncodedPassword);
    }
  }

  /**
   * Sets the PasswordEncoder instance to be used to encode and validate passwords. If
   * not set, the password will be compared using
   * {@link PasswordEncoderFactories#createDelegatingPasswordEncoder()}
   *
   * @param passwordEncoder must be an instance of one of the {@code PasswordEncoder}
   * types.
   */
  public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
    Assert.notNull(passwordEncoder, "passwordEncoder is required");
    this.passwordEncoder = () -> passwordEncoder;
    this.userNotFoundEncodedPassword = null;
  }

  protected PasswordEncoder getPasswordEncoder() {
    return this.passwordEncoder.get();
  }

  protected UserDetailsService getUserDetailsService() {
    return this.userDetailsService;
  }

  public void setUserDetailsPasswordService(UserDetailsPasswordService userDetailsPasswordService) {
    Assert.notNull(userDetailsPasswordService, "userDetailsPasswordService is required");
    this.userDetailsPasswordService = userDetailsPasswordService;
  }

  /**
   * Sets the {@link CompromisedPasswordChecker} to be used before creating a successful
   * authentication. Defaults to {@code null}.
   *
   * @param compromisedPasswordChecker the {@link CompromisedPasswordChecker} to use
   */
  public void setCompromisedPasswordChecker(CompromisedPasswordChecker compromisedPasswordChecker) {
    Assert.notNull(compromisedPasswordChecker, "compromisedPasswordChecker is required");
    this.compromisedPasswordChecker = compromisedPasswordChecker;
  }

}
