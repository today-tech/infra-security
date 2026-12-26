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

package infra.security.authentication.jaas;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import org.jspecify.annotations.Nullable;

import java.util.Map;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.login.LoginException;
import javax.security.auth.spi.LoginModule;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;

/**
 * An implementation of {@link LoginModule} that uses a INFRA Security
 * {@link SecurityContext SecurityContext} to
 * provide authentication.
 * <p>
 * This LoginModule provides opposite functionality to the
 * {@link JaasAuthenticationProvider} API, and should not really be used in conjunction
 * with it.
 * <p>
 * The {@link JaasAuthenticationProvider} allows INFRA Security to authenticate against
 * Jaas.
 * <p>
 * The SecurityContextLoginModule allows a Jaas based application to authenticate against
 * INFRA Security. If there is no Authentication in the {@link SecurityContextHolder} the
 * login() method will throw a LoginException by default. This functionality can be
 * changed with the <tt>ignoreMissingAuthentication</tt> option by setting it to "true".
 * Setting ignoreMissingAuthentication=true will tell the SecurityContextLoginModule to
 * simply return false and be ignored if the authentication is null.
 *
 * @author Brian Moseley
 * @author Ray Krueger
 */
public class SecurityContextLoginModule implements LoginModule {

  private static final Logger log = LoggerFactory.getLogger(SecurityContextLoginModule.class);

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private @Nullable Authentication authen;

  private @Nullable Subject subject;

  private boolean ignoreMissingAuthentication = false;

  /**
   * Abort the authentication process by forgetting the INFRA Security
   * <code>Authentication</code>.
   *
   * @return true if this method succeeded, or false if this <code>LoginModule</code>
   * should be ignored.
   */
  @Override
  public boolean abort() {
    if (this.authen == null) {
      return false;
    }
    this.authen = null;
    return true;
  }

  /**
   * Authenticate the <code>Subject</code> (phase two) by adding the INFRA Security
   * <code>Authentication</code> to the <code>Subject</code>'s principals.
   *
   * @return true if this method succeeded, or false if this <code>LoginModule</code>
   * should be ignored.
   */
  @Override
  public boolean commit() {
    if (this.authen == null) {
      return false;
    }
    Assert.notNull(this.subject, "subject is required");
    this.subject.getPrincipals().add(this.authen);
    return true;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  @Nullable Authentication getAuthentication() {
    return this.authen;
  }

  @Nullable Subject getSubject() {
    return this.subject;
  }

  /**
   * Initialize this <code>LoginModule</code>. Ignores the callback handler, since the
   * code establishing the <code>LoginContext</code> likely won't provide one that
   * understands INFRA Security. Also ignores the <code>sharedState</code> and
   * <code>options</code> parameters, since none are recognized.
   *
   * @param subject the <code>Subject</code> to be authenticated.
   * @param callbackHandler is ignored
   * @param sharedState is ignored
   * @param options are ignored
   */
  @Override
  @SuppressWarnings("unchecked")
  public void initialize(Subject subject, CallbackHandler callbackHandler, Map sharedState, Map options) {
    this.subject = subject;
    if (options != null) {
      this.ignoreMissingAuthentication = "true".equals(options.get("ignoreMissingAuthentication"));
    }
  }

  /**
   * Authenticate the <code>Subject</code> (phase one) by extracting the INFRA Security
   * <code>Authentication</code> from the current <code>SecurityContext</code>.
   *
   * @return true if the authentication succeeded, or false if this
   * <code>LoginModule</code> should be ignored.
   * @throws LoginException if the authentication fails
   */
  @Override
  public boolean login() throws LoginException {
    this.authen = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (this.authen != null) {
      return true;
    }
    String msg = "Login cannot complete, authentication not found in security context";
    if (!this.ignoreMissingAuthentication) {
      throw new LoginException(msg);
    }
    log.warn(msg);
    return false;
  }

  /**
   * Log out the <code>Subject</code>.
   *
   * @return true if this method succeeded, or false if this <code>LoginModule</code>
   * should be ignored.
   */
  @Override
  public boolean logout() {
    if (this.authen == null) {
      return false;
    }
    Assert.notNull(this.subject, "subject is required");
    this.subject.getPrincipals().remove(this.authen);
    this.authen = null;
    return true;
  }

}
