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

import java.io.IOException;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

import infra.beans.factory.InitializingBean;
import infra.http.uri.UriComponentsBuilder;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authorization.RequiredFactorError;
import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.PortMapper;
import infra.security.web.PortMapperImpl;
import infra.security.web.RedirectStrategy;
import infra.security.web.WebAttributes;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.util.RedirectUrlBuilder;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.util.CollectionUtils;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Used by the {@link ExceptionTranslationFilter} to commence a form login authentication
 * via the {@link UsernamePasswordAuthenticationFilter}.
 * <p>
 * Holds the location of the login form in the {@code loginFormUrl} property, and uses
 * that to build a redirect URL to the login page. Alternatively, an absolute URL can be
 * set in this property and that will be used exclusively.
 * <p>
 * When using a relative URL, you can set the {@code forceHttps} property to true, to
 * force the protocol used for the login form to be {@code HTTPS}, even if the original
 * intercepted request for a resource used the {@code HTTP} protocol. When this happens,
 * after a successful login (via HTTPS), the original resource will still be accessed as
 * HTTP, via the original request URL. For the forced HTTPS feature to work, the
 * {@link PortMapper} is consulted to determine the HTTP:HTTPS pairs. The value of
 * {@code forceHttps} will have no effect if an absolute URL is used.
 *
 * @author Ben Alex
 * @author colin sampaleanu
 * @author Omri Spector
 * @author Luke Taylor
 * @author Michal Okosy
 */
public class LoginUrlAuthenticationEntryPoint implements AuthenticationEntryPoint, InitializingBean {

  private static final Logger logger = LoggerFactory.getLogger(LoginUrlAuthenticationEntryPoint.class);

  private static final String FACTOR_PREFIX = "FACTOR_";

  private PortMapper portMapper = new PortMapperImpl();

  private String loginFormUrl;

  private boolean forceHttps = false;

  private boolean useForward = false;

  private boolean favorRelativeUris = true;

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  /**
   * @param loginFormUrl URL where the login page can be found. Should either be
   * relative to the web-app context path (include a leading {@code /}) or an absolute
   * URL.
   */
  public LoginUrlAuthenticationEntryPoint(String loginFormUrl) {
    Assert.notNull(loginFormUrl, "loginFormUrl is required");
    this.loginFormUrl = loginFormUrl;
  }

  @Override
  public void afterPropertiesSet() {
    Assert.isTrue(StringUtils.hasText(this.loginFormUrl) && UrlUtils.isValidRedirectUrl(this.loginFormUrl),
            "loginFormUrl must be specified and must be a valid redirect URL");
    Assert.isTrue(!this.useForward || !UrlUtils.isAbsoluteUrl(this.loginFormUrl),
            "useForward must be false if using an absolute loginFormURL");
    Assert.notNull(this.portMapper, "portMapper must be specified");
  }

  /**
   * Allows subclasses to modify the login form URL that should be applicable for a
   * given request.
   *
   * @param request the request
   * @param exception the exception
   * @return the URL (cannot be null or empty; defaults to {@link #getLoginFormUrl()})
   */
  @SuppressWarnings("unchecked")
  protected String determineUrlToUseForThisRequest(ServerHttpExchange request, AuthenticationException exception) {
    Collection<RequiredFactorError> factorErrors = getAttribute(request, WebAttributes.REQUIRED_FACTOR_ERRORS, Collection.class);
    if (CollectionUtils.isEmpty(factorErrors)) {
      return getLoginFormUrl();
    }
    List<String> factorTypes = factorErrors.stream()
            .map((factorError) -> factorError.getRequiredFactor().getAuthority())
            .map((a) -> a.substring(FACTOR_PREFIX.length()).toLowerCase(Locale.ROOT))
            .toList();
    List<String> factorReasons = factorErrors.stream()
            .map((factorError) -> factorError.isExpired() ? "expired" : "missing")
            .toList();
    return UriComponentsBuilder.forURIString(getLoginFormUrl())
            .queryParam("factor.type", factorTypes)
            .queryParam("factor.reason", factorReasons)
            .toUriString();
  }

  private static <T> @Nullable T getAttribute(ServerHttpExchange request, String name, Class<T> clazz) {
    Object value = request.getAttribute(name);
    if (value == null) {
      return null;
    }
    String message = String.format("Found %s in %s, but expecting a %s", value.getClass(), name, clazz);
    Assert.isInstanceOf(clazz, value, message);
    return (T) value;
  }

  /**
   * Performs the redirect (or forward) to the login form URL.
   */
  @Override
  public void commence(ServerHttpExchange context, AuthenticationException authException) throws Exception {
    if (!this.useForward) {
      // redirect to login page. Use https if forceHttps true
      String redirectUrl = buildRedirectUrlToLoginPage(context, authException);
      this.redirectStrategy.sendRedirect(context, redirectUrl);
      return;
    }
    String redirectUrl = null;
    if (requiresRewrite(context)) {
      // First redirect the current request to HTTPS. When that request is received,
      // the forward to the login page will be used.
      redirectUrl = buildHttpsRedirectUrlForRequest(context);
    }
    if (redirectUrl != null) {
      this.redirectStrategy.sendRedirect(context, redirectUrl);
      return;
    }
    String loginForm = determineUrlToUseForThisRequest(context, authException);
    logger.debug("Server side forward to: {}", loginForm);
    context.forward(loginForm);
  }

  protected String buildRedirectUrlToLoginPage(ServerHttpExchange request, AuthenticationException authException) {
    String loginForm = determineUrlToUseForThisRequest(request, authException);
    if (UrlUtils.isAbsoluteUrl(loginForm)) {
      return loginForm;
    }
    if (requiresRewrite(request)) {
      return httpsUri(request, loginForm);
    }
    return this.favorRelativeUris ? loginForm : absoluteUri(request, loginForm).getUrl();
  }

  private boolean requiresRewrite(ServerHttpExchange request) {
    return this.forceHttps && "http".equals(request.getScheme());
  }

  private String httpsUri(ServerHttpExchange request, String path) {
    int serverPort = getServerPort(request);
    Integer httpsPort = this.portMapper.lookupHttpsPort(serverPort);
    if (httpsPort == null) {
      logger.warn("Unable to redirect to HTTPS as no port mapping found for HTTP port {}", serverPort);
      return this.favorRelativeUris ? path : absoluteUri(request, path).getUrl();
    }
    RedirectUrlBuilder builder = absoluteUri(request, path);
    builder.setScheme("https");
    builder.setPort(httpsPort);
    return builder.getUrl();
  }

  private RedirectUrlBuilder absoluteUri(ServerHttpExchange request, String path) {
    RedirectUrlBuilder urlBuilder = new RedirectUrlBuilder();
    urlBuilder.setScheme(request.getScheme());
    urlBuilder.setServerName(request.getServerName());
    urlBuilder.setPort(getServerPort(request));
    urlBuilder.setPath(request.getRequestPath().contextPath().value() + path);
    return urlBuilder;
  }

  /**
   * Builds a URL to redirect the supplied request to HTTPS. Used to redirect the
   * current request to HTTPS, before doing a forward to the login page.
   */
  protected @Nullable String buildHttpsRedirectUrlForRequest(ServerHttpExchange request) throws IOException {
    int serverPort = getServerPort(request);
    Integer httpsPort = this.portMapper.lookupHttpsPort(serverPort);
    if (httpsPort != null) {
      RedirectUrlBuilder urlBuilder = new RedirectUrlBuilder();
      urlBuilder.setScheme("https");
      urlBuilder.setServerName(request.getServerName());
      urlBuilder.setPort(httpsPort);
      urlBuilder.setQuery(request.getQueryString());
      urlBuilder.setPath(request.getRequestURI());
      return urlBuilder.getUrl();
    }
    // Fall through to server-side forward with warning message
    logger.warn("Unable to redirect to HTTPS as no port mapping found for HTTP port {}", serverPort);
    return null;
  }

  public int getServerPort(ServerHttpExchange request) {
    return this.portMapper.getServerPort(request);
  }

  /**
   * Set to true to force login form access to be via https. If this value is true (the
   * default is false), and the incoming request for the protected resource which
   * triggered the interceptor was not already <code>https</code>, then the client will
   * first be redirected to an https URL, even if <tt>serverSideRedirect</tt> is set to
   * <tt>true</tt>.
   */
  public void setForceHttps(boolean forceHttps) {
    this.forceHttps = forceHttps;
  }

  protected boolean isForceHttps() {
    return this.forceHttps;
  }

  public String getLoginFormUrl() {
    return this.loginFormUrl;
  }

  public void setPortMapper(PortMapper portMapper) {
    Assert.notNull(portMapper, "portMapper is required");
    this.portMapper = portMapper;
  }

  protected PortMapper getPortMapper() {
    return this.portMapper;
  }

  /**
   * Configures whether to forward to the {@code loginFormUrl} using
   * {@link ServerHttpExchange#forward(String)}.
   *
   * @param useForward true if a forward to the login page should be used. Must be false
   * (the default) if {@code loginFormUrl} is set to an absolute value.
   */
  public void setUseForward(boolean useForward) {
    this.useForward = useForward;
  }

  protected boolean isUseForward() {
    return this.useForward;
  }

  /**
   * Favor using relative URIs when formulating a redirect.
   *
   * <p>
   * Note that a relative redirect is not always possible. For example, when redirecting
   * from {@code http} to {@code https}, the URL needs to be absolute.
   * </p>
   *
   * @param favorRelativeUris whether to favor relative URIs or not
   */
  public void setFavorRelativeUris(boolean favorRelativeUris) {
    this.favorRelativeUris = favorRelativeUris;
  }

}
