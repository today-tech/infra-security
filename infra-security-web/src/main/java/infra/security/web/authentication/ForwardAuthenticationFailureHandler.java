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

import infra.util.Assert;
import infra.security.core.AuthenticationException;
import infra.security.web.WebAttributes;
import infra.security.web.util.UrlUtils;
import infra.web.ServerHttpExchange;

/**
 * <p>
 * Forward Authentication Failure Handler
 * </p>
 *
 * @author Shazin Sadakath
 */
public class ForwardAuthenticationFailureHandler implements AuthenticationFailureHandler {

  private final String forwardUrl;

  public ForwardAuthenticationFailureHandler(String forwardUrl) {
    Assert.isTrue(UrlUtils.isValidRedirectUrl(forwardUrl), () -> "'" + forwardUrl + "' is not a valid forward URL");
    this.forwardUrl = forwardUrl;
  }

  @Override
  public void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws Exception {
    request.setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, exception);
    request.forward(forwardUrl);
  }

}
