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

package infra.security.web.authentication.ott;

import infra.http.HttpMethod;

import infra.security.web.authentication.AbstractAuthenticationProcessingFilter;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Filter that processes a one-time token for log in.
 * <p>
 * By default, it uses {@link OneTimeTokenAuthenticationConverter} to extract the token
 * from the request.
 *
 * @author Daniel Garnier-Moiroux
 */
public final class OneTimeTokenAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

  public static final String DEFAULT_LOGIN_PROCESSING_URL = "/login/ott";

  public OneTimeTokenAuthenticationFilter() {
    super(pathPattern(HttpMethod.POST, DEFAULT_LOGIN_PROCESSING_URL).withinApplication());
    setAuthenticationConverter(new OneTimeTokenAuthenticationConverter());
  }

}
