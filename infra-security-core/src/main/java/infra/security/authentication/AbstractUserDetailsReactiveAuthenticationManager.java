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

package infra.security.authentication;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import org.jspecify.annotations.Nullable;

import infra.context.MessageSource;
import infra.context.MessageSourceAware;
import infra.context.support.MessageSourceAccessor;
import infra.util.Assert;

import infra.security.authentication.password.CompromisedPasswordChecker;
import infra.security.authentication.password.CompromisedPasswordDecision;
import infra.security.authentication.password.CompromisedPasswordException;
import infra.security.authentication.password.ReactiveCompromisedPasswordChecker;
import infra.security.core.Authentication;
import infra.security.core.InfraSecurityMessageSource;
import infra.security.core.userdetails.ReactiveUserDetailsPasswordService;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsChecker;
import infra.security.crypto.factory.PasswordEncoderFactories;
import infra.security.crypto.password.NoOpPasswordEncoder;
import infra.security.crypto.password.PasswordEncoder;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

/**
 * A base {@link ReactiveAuthenticationManager} that allows subclasses to override and
 * work with {@link UserDetails} objects.
 *
 * <p>
 * Upon successful validation, a <code>UsernamePasswordAuthenticationToken</code> will be
 * created and returned to the caller. The token will include as its principal either a
 * <code>String</code> representation of the username, or the {@link UserDetails} that was
 * returned from the authentication repository.
 *
 * @author Eddú Meléndez
 */
public abstract class AbstractUserDetailsReactiveAuthenticationManager
        implements ReactiveAuthenticationManager, MessageSourceAware {

  protected final Logger logger = LoggerFactory.getLogger(getClass());

  protected MessageSourceAccessor messages = InfraSecurityMessageSource.getAccessor();

  private PasswordEncoder passwordEncoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();

  private ReactiveUserDetailsPasswordService userDetailsPasswordService = ReactiveUserDetailsPasswordService.NOOP;

  private Scheduler scheduler = Schedulers.boundedElastic();

  private UserDetailsChecker preAuthenticationChecks = this::defaultPreAuthenticationChecks;

  private UserDetailsChecker postAuthenticationChecks = this::defaultPostAuthenticationChecks;

  private @Nullable ReactiveCompromisedPasswordChecker compromisedPasswordChecker;

  private void defaultPreAuthenticationChecks(UserDetails user) {
    if (!user.isAccountNonLocked()) {
      this.logger.debug("User account is locked");
      throw new LockedException(this.messages.getMessage("AbstractUserDetailsAuthenticationProvider.locked",
              "User account is locked"));
    }
    if (!user.isEnabled()) {
      this.logger.debug("User account is disabled");
      throw new DisabledException(
              this.messages.getMessage("AbstractUserDetailsAuthenticationProvider.disabled", "User is disabled"));
    }
    if (!user.isAccountNonExpired()) {
      this.logger.debug("User account is expired");
      throw new AccountExpiredException(this.messages
              .getMessage("AbstractUserDetailsAuthenticationProvider.expired", "User account has expired"));
    }
  }

  private void defaultPostAuthenticationChecks(UserDetails user) {
    if (!user.isCredentialsNonExpired()) {
      this.logger.debug("User account credentials have expired");
      throw new CredentialsExpiredException(this.messages.getMessage(
              "AbstractUserDetailsAuthenticationProvider.credentialsExpired", "User credentials have expired"));
    }
  }

  @Override
  public Mono<Authentication> authenticate(Authentication authentication) {
    String username = authentication.getName();
    String presentedPassword = (authentication.getCredentials() != null)
            ? authentication.getCredentials().toString() : null;
    // @formatter:off
		return retrieveUser(username)
				.doOnNext(this.preAuthenticationChecks::check)
				.publishOn(this.scheduler)
				.filter((userDetails) -> this.passwordEncoder.matches(presentedPassword, userDetails.getPassword()))
				.switchIfEmpty(Mono.defer(() -> Mono.error(new BadCredentialsException("Invalid Credentials"))))
				.flatMap((userDetails) -> checkCompromisedPassword(presentedPassword).thenReturn(userDetails))
				.flatMap((userDetails) -> upgradeEncodingIfNecessary(userDetails, presentedPassword))
				.doOnNext(this.postAuthenticationChecks::check)
				.map(this::createUsernamePasswordAuthenticationToken);
		// @formatter:on
  }

  private Mono<Void> checkCompromisedPassword(@Nullable String password) {
    if (this.compromisedPasswordChecker == null) {
      return Mono.empty();
    }
    return this.compromisedPasswordChecker.check(password)
            .filter(CompromisedPasswordDecision::isCompromised)
            .flatMap((compromised) -> Mono.error(new CompromisedPasswordException(
                    "The provided password is compromised, please change your password")));
  }

  private Mono<UserDetails> upgradeEncodingIfNecessary(UserDetails userDetails, @Nullable String presentedPassword) {
    String existingEncodedPassword = userDetails.getPassword();
    boolean upgradeEncoding = existingEncodedPassword != null
            && this.passwordEncoder.upgradeEncoding(existingEncodedPassword);
    if (upgradeEncoding) {
      String newPassword = this.passwordEncoder.encode(presentedPassword);
      return this.userDetailsPasswordService.updatePassword(userDetails, newPassword);
    }
    return Mono.just(userDetails);
  }

  private UsernamePasswordAuthenticationToken createUsernamePasswordAuthenticationToken(UserDetails userDetails) {
    return UsernamePasswordAuthenticationToken.authenticated(userDetails, userDetails.getPassword(),
            userDetails.getAuthorities());
  }

  /**
   * The {@link PasswordEncoder} that is used for validating the password. The default
   * is {@link PasswordEncoderFactories#createDelegatingPasswordEncoder()}
   *
   * @param passwordEncoder the {@link PasswordEncoder} to use. Cannot be null
   */
  public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
    Assert.notNull(passwordEncoder, "passwordEncoder is required");
    this.passwordEncoder = passwordEncoder;
  }

  /**
   * Sets the {@link Scheduler} used by the
   * {@link UserDetailsRepositoryReactiveAuthenticationManager}. The default is
   * {@code Schedulers.newParallel(String)} because modern password encoding is a CPU
   * intensive task that is non blocking. This means validation is bounded by the number
   * of CPUs. Some applications may want to customize the {@link Scheduler}. For
   * example, if users are stuck using the insecure
   * {@link NoOpPasswordEncoder} they might
   * want to leverage {@code Schedulers.immediate()}.
   *
   * @param scheduler the {@link Scheduler} to use. Cannot be null.
   */
  public void setScheduler(Scheduler scheduler) {
    Assert.notNull(scheduler, "scheduler is required");
    this.scheduler = scheduler;
  }

  /**
   * Sets the service to use for upgrading passwords on successful authentication.
   *
   * @param userDetailsPasswordService the service to use
   */
  public void setUserDetailsPasswordService(ReactiveUserDetailsPasswordService userDetailsPasswordService) {
    Assert.notNull(userDetailsPasswordService, "userDetailsPasswordService is required");
    this.userDetailsPasswordService = userDetailsPasswordService;
  }

  /**
   * Sets the strategy which will be used to validate the loaded <tt>UserDetails</tt>
   * object after authentication occurs.
   *
   * @param postAuthenticationChecks The {@link UserDetailsChecker}
   */
  public void setPostAuthenticationChecks(UserDetailsChecker postAuthenticationChecks) {
    Assert.notNull(this.postAuthenticationChecks, "postAuthenticationChecks is required");
    this.postAuthenticationChecks = postAuthenticationChecks;
  }

  @Override
  public void setMessageSource(MessageSource messageSource) {
    Assert.notNull(messageSource, "messageSource is required");
    this.messages = new MessageSourceAccessor(messageSource);
  }

  /**
   * Sets the {@link ReactiveCompromisedPasswordChecker} to be used before creating a
   * successful authentication. Defaults to {@code null}.
   *
   * @param compromisedPasswordChecker the {@link CompromisedPasswordChecker} to use
   */
  public void setCompromisedPasswordChecker(ReactiveCompromisedPasswordChecker compromisedPasswordChecker) {
    this.compromisedPasswordChecker = compromisedPasswordChecker;
  }

  /**
   * Allows subclasses to retrieve the <code>UserDetails</code> from an
   * implementation-specific location.
   *
   * @param username The username to retrieve
   * @return the user information. If authentication fails, a Mono error is returned.
   */
  protected abstract Mono<UserDetails> retrieveUser(String username);

}
