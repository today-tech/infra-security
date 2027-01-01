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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.authentication;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

import static infra.http.HttpMethod.POST;

/**
 * Processes an authentication form submission. Called
 * {@code AuthenticationProcessingFilter} prior to INFRA Security 3.0.
 * <p>
 * Login forms must present two parameters to this filter: a username and password. The
 * default parameter names to use are contained in the static fields
 * {@link #INFRA_SECURITY_FORM_USERNAME_KEY} and
 * {@link #INFRA_SECURITY_FORM_PASSWORD_KEY}. The parameter names can also be changed by
 * setting the {@code usernameParameter} and {@code passwordParameter} properties.
 * <p>
 * This filter by default responds to the URL {@code /login}.
 *
 * @author Ben Alex
 * @author Colin Sampaleanu
 * @author Luke Taylor
 */
public class UsernamePasswordAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

  public static final String INFRA_SECURITY_FORM_USERNAME_KEY = "username";

  public static final String INFRA_SECURITY_FORM_PASSWORD_KEY = "password";

  private static final RequestMatcher DEFAULT_PATH_REQUEST_MATCHER = PathPatternRequestMatcher.withDefaults()
          .matcher(POST, "/login").withinApplication();

  private String usernameParameter = INFRA_SECURITY_FORM_USERNAME_KEY;

  private String passwordParameter = INFRA_SECURITY_FORM_PASSWORD_KEY;

  private boolean postOnly = true;

  public UsernamePasswordAuthenticationFilter() {
    super(DEFAULT_PATH_REQUEST_MATCHER);
  }

  public UsernamePasswordAuthenticationFilter(AuthenticationManager authenticationManager) {
    super(DEFAULT_PATH_REQUEST_MATCHER, authenticationManager);
  }

  @Override
  public Authentication attemptAuthentication(ServerHttpExchange request) throws AuthenticationException {
    if (this.postOnly && request.getMethod() != POST) {
      throw new AuthenticationServiceException("Authentication method not supported: " + request.getMethod());
    }
    String username = obtainUsername(request);
    username = (username != null) ? username.trim() : "";
    String password = obtainPassword(request);
    password = (password != null) ? password : "";
    var authRequest = UsernamePasswordAuthenticationToken.unauthenticated(username, password);
    // Allow subclasses to set the "details" property
    setDetails(request, authRequest);
    return this.getAuthenticationManager().authenticate(authRequest);
  }

  /**
   * Enables subclasses to override the composition of the password, such as by
   * including additional values and a separator.
   * <p>
   * This might be used for example if a postcode/zipcode was required in addition to
   * the password. A delimiter such as a pipe (|) should be used to separate the
   * password and extended value(s). The <code>AuthenticationDao</code> will need to
   * generate the expected password in a corresponding manner.
   * </p>
   *
   * @param request so that request attributes can be retrieved
   * @return the password that will be presented in the <code>Authentication</code>
   * request token to the <code>AuthenticationManager</code>
   */
  protected @Nullable String obtainPassword(ServerHttpExchange request) {
    return request.getParameter(this.passwordParameter);
  }

  /**
   * Enables subclasses to override the composition of the username, such as by
   * including additional values and a separator.
   *
   * @param request so that request attributes can be retrieved
   * @return the username that will be presented in the <code>Authentication</code>
   * request token to the <code>AuthenticationManager</code>
   */
  protected @Nullable String obtainUsername(ServerHttpExchange request) {
    return request.getParameter(this.usernameParameter);
  }

  /**
   * Provided so that subclasses may configure what is put into the authentication
   * request's details property.
   *
   * @param request that an authentication request is being created for
   * @param authRequest the authentication request object that should have its details
   * set
   */
  protected void setDetails(ServerHttpExchange request, UsernamePasswordAuthenticationToken authRequest) {
    authRequest.setDetails(this.authenticationDetailsSource.buildDetails(request));
  }

  /**
   * Sets the parameter name which will be used to obtain the username from the login
   * request.
   *
   * @param usernameParameter the parameter name. Defaults to "username".
   */
  public void setUsernameParameter(String usernameParameter) {
    Assert.hasText(usernameParameter, "Username parameter must not be empty or null");
    this.usernameParameter = usernameParameter;
  }

  /**
   * Sets the parameter name which will be used to obtain the password from the login
   * request.
   *
   * @param passwordParameter the parameter name. Defaults to "password".
   */
  public void setPasswordParameter(String passwordParameter) {
    Assert.hasText(passwordParameter, "Password parameter must not be empty or null");
    this.passwordParameter = passwordParameter;
  }

  /**
   * Defines whether only HTTP POST requests will be allowed by this filter. If set to
   * true, and an authentication request is received which is not a POST request, an
   * exception will be raised immediately and authentication will not be attempted. The
   * <tt>unsuccessfulAuthentication()</tt> method will be called as if handling a failed
   * authentication.
   * <p>
   * Defaults to <tt>true</tt> but may be overridden by subclasses.
   */
  public void setPostOnly(boolean postOnly) {
    this.postOnly = postOnly;
  }

  public final String getUsernameParameter() {
    return this.usernameParameter;
  }

  public final String getPasswordParameter() {
    return this.passwordParameter;
  }

}
