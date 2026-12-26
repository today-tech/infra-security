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

package infra.security.web;

import infra.security.core.AuthenticationException;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.web.ServerHttpExchange;

/**
 * Used by {@link ExceptionTranslationFilter} to commence an authentication scheme.
 *
 * @author Ben Alex
 */
public interface AuthenticationEntryPoint {

  /**
   * Commences an authentication scheme.
   * <p>
   * <code>ExceptionTranslationFilter</code> will populate the <code>Session</code>
   * attribute named
   * <code>AbstractAuthenticationProcessingFilter.INFRA_SECURITY_SAVED_REQUEST_KEY</code>
   * with the requested target URL before calling this method.
   * <p>
   * Implementations should modify the headers on the <code>MockResponse</code> as
   * necessary to commence the authentication process.
   *
   * @param context that resulted in an <code>AuthenticationException</code>
   * @param authException that caused the invocation
   */
  void commence(ServerHttpExchange context, AuthenticationException authException)
          throws Exception;

}
