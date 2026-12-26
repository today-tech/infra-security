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

package infra.security.web.authentication.logout;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.web.util.UrlUtils;
import infra.web.ServerHttpExchange;

/**
 * {@link LogoutSuccessHandler} implementation that will perform a request dispatcher
 * "forward" to the specified target URL.
 *
 * @author Vedran Pavic
 */
public class ForwardLogoutSuccessHandler implements LogoutSuccessHandler {

  private final String targetUrl;

  /**
   * Construct a new {@link ForwardLogoutSuccessHandler} with the given target URL.
   *
   * @param targetUrl the target URL
   */
  public ForwardLogoutSuccessHandler(String targetUrl) {
    Assert.isTrue(UrlUtils.isValidRedirectUrl(targetUrl), () -> "'" + targetUrl + "' is not a valid target URL");
    this.targetUrl = targetUrl;
  }

  @Override
  public void onLogoutSuccess(ServerHttpExchange request, @Nullable Authentication authentication) throws Exception {
    request.forward(targetUrl);
  }

}
