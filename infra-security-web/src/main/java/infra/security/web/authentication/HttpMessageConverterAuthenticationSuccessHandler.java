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

package infra.security.web.authentication;

import infra.http.MediaType;
import infra.http.converter.GenericHttpMessageConverter;
import infra.http.converter.HttpMessageConverter;
import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthenticationSuccessHandler} that writes a JSON response with the redirect
 * URL and an authenticated status similar to:
 * <p>
 * <code>
 * {
 * "redirectUrl": "/user/profile",
 * "authenticated": true
 * }
 * </code>
 *
 * @author Rob Winch
 */
public final class HttpMessageConverterAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

  private HttpMessageConverter<Object> converter = HttpMessageConverters.getJsonMessageConverter();

  private RequestCache requestCache = new HttpSessionRequestCache();

  /**
   * Sets the {@link GenericHttpMessageConverter} to write to the response.
   *
   * @param converter the {@link GenericHttpMessageConverter} to use. Cannot be null.
   */
  public void setConverter(HttpMessageConverter<Object> converter) {
    Assert.notNull(converter, "converter is required");
    this.converter = converter;
  }

  /**
   * Sets the {@link RequestCache} to use. The default is
   * {@link HttpSessionRequestCache}.
   *
   * @param requestCache the {@link RequestCache} to use. Cannot be null
   */
  public void setRequestCache(RequestCache requestCache) {
    Assert.notNull(requestCache, "requestCache is required");
    this.requestCache = requestCache;
  }

  @Override
  public void onAuthenticationSuccess(ServerHttpExchange request, Authentication authentication) throws Exception {
    final SavedRequest savedRequest = this.requestCache.getRequest(request);
    final String redirectUrl = (savedRequest != null) ? savedRequest.getRedirectUrl() : "/";
    this.requestCache.removeRequest(request);
    this.converter.write(new AuthenticationSuccess(redirectUrl), MediaType.APPLICATION_JSON, request.asHttpOutputMessage());
  }

  /**
   * A response object used to write the JSON response for successful authentication.
   * <p>
   * NOTE: We should be careful about writing {@link Authentication} or
   * {@link Authentication#getPrincipal()} to the response since it contains
   * credentials.
   */
  public static final class AuthenticationSuccess {

    private final String redirectUrl;

    private AuthenticationSuccess(String redirectUrl) {
      this.redirectUrl = redirectUrl;
    }

    public String getRedirectUrl() {
      return this.redirectUrl;
    }

    public boolean isAuthenticated() {
      return true;
    }

  }

}
