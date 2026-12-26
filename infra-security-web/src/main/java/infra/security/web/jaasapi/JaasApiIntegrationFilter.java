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

package infra.security.web.jaasapi;

import org.jspecify.annotations.Nullable;

import java.security.PrivilegedExceptionAction;

import javax.security.auth.Subject;
import javax.security.auth.login.LoginContext;

import infra.util.Assert;
import infra.security.authentication.jaas.JaasAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * <p>
 * A <code>Filter</code> which attempts to obtain a JAAS <code>Subject</code> and continue
 * the <code>FilterChain</code> running as that <code>Subject</code>.
 * </p>
 * <p>
 * By using this <code>Filter</code> in conjunction with Infra
 * <code>JaasAuthenticationProvider</code> both Infra <code>SecurityContext</code> and
 * a JAAS <code>Subject</code> can be populated simultaneously. This is useful when
 * integrating with code that requires a JAAS <code>Subject</code> to be populated.
 * </p>
 *
 * @author Rob Winch
 * @see #doFilter(ServerHttpExchange, FilterChain)
 * @see #obtainSubject(ServerHttpExchange)
 */
public class JaasApiIntegrationFilter extends GenericFilterBean {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private boolean createEmptySubject;

  /**
   * <p>
   * Attempts to obtain and run as a JAAS <code>Subject</code> using
   * {@link #obtainSubject(ServerHttpExchange)}.
   * </p>
   *
   * <p>
   * If the <code>Subject</code> is <code>null</code> and <tt>createEmptySubject</tt> is
   * <code>true</code>, an empty, writeable <code>Subject</code> is used. This allows
   * for the <code>Subject</code> to be populated at the time of login. If the
   * <code>Subject</code> is <code>null</code>, the <code>FilterChain</code> continues
   * with no additional processing. If the <code>Subject</code> is not <code>null</code>
   * , the <code>FilterChain</code> is ran with
   * {@link Subject#doAs(Subject, PrivilegedExceptionAction)} in conjunction with the
   * <code>Subject</code> obtained.
   * </p>
   */
  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    Subject subject = obtainSubject(request);
    if (subject == null && this.createEmptySubject) {
      this.logger.debug("Subject returned was null and createEmptySubject is true; "
              + "creating new empty subject to run as.");
      subject = new Subject();
    }
    if (subject == null) {
      this.logger.debug("Subject is null continue running with no Subject.");
      chain.doFilter(request);
      return;
    }
    this.logger.debug("Running as Subject {}", subject);
    Subject.doAs(subject, (PrivilegedExceptionAction<Object>) () -> {
      chain.doFilter(request);
      return null;
    });
  }

  /**
   * <p>
   * Obtains the <code>Subject</code> to run as or <code>null</code> if no
   * <code>Subject</code> is available.
   * </p>
   * <p>
   * The default implementation attempts to obtain the <code>Subject</code> from the
   * <code>SecurityContext</code>'s <code>Authentication</code>. If it is of type
   * <code>JaasAuthenticationToken</code> and is authenticated, the <code>Subject</code>
   * is returned from it. Otherwise, <code>null</code> is returned.
   * </p>
   *
   * @param request the current <code>ServerHttpExchange</code>
   * @return the Subject to run as or <code>null</code> if no <code>Subject</code> is
   * available.
   */
  protected @Nullable Subject obtainSubject(ServerHttpExchange request) {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    this.logger.debug("Attempting to obtainSubject using authentication : {}", authentication);
    if (authentication == null) {
      return null;
    }
    if (!authentication.isAuthenticated()) {
      return null;
    }
    if (!(authentication instanceof JaasAuthenticationToken token)) {
      return null;
    }
    LoginContext loginContext = token.getLoginContext();
    if (loginContext == null) {
      return null;
    }
    return loginContext.getSubject();
  }

  /**
   * Sets <code>createEmptySubject</code>. If the value is <code>true</code>, and
   * {@link #obtainSubject(ServerHttpExchange)} returns <code>null</code>, an empty,
   * writeable <code>Subject</code> is created instead. Otherwise no
   * <code>Subject</code> is used. The default is <code>false</code>.
   *
   * @param createEmptySubject the new value
   */
  public final void setCreateEmptySubject(boolean createEmptySubject) {
    this.createEmptySubject = createEmptySubject;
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

}
