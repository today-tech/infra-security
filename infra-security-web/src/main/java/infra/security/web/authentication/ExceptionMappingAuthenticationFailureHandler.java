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

import java.util.HashMap;
import java.util.Map;

import infra.util.Assert;
import infra.security.core.AuthenticationException;
import infra.security.web.util.UrlUtils;
import infra.web.ServerHttpExchange;

/**
 * Uses the internal map of exceptions types to URLs to determine the destination on
 * authentication failure. The keys are the full exception class names.
 * <p>
 * If a match isn't found, falls back to the behaviour of the parent class,
 * {@link SimpleUrlAuthenticationFailureHandler}.
 * <p>
 * The map of exception names to URLs should be injected by setting the
 * <tt>exceptionMappings</tt> property.
 *
 * @author Luke Taylor
 */
public class ExceptionMappingAuthenticationFailureHandler extends SimpleUrlAuthenticationFailureHandler {

  private final Map<String, String> failureUrlMap = new HashMap<>();

  @Override
  public void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws Exception {
    String url = this.failureUrlMap.get(exception.getClass().getName());
    if (url != null) {
      getRedirectStrategy().sendRedirect(request, url);
    }
    else {
      super.onAuthenticationFailure(request, exception);
    }
  }

  /**
   * Sets the map of exception types (by name) to URLs.
   *
   * @param failureUrlMap the map keyed by the fully-qualified name of the exception
   * class, with the corresponding failure URL as the value.
   * @throws IllegalArgumentException if the entries are not Strings or the URL is not
   * valid.
   */
  public void setExceptionMappings(Map<?, ?> failureUrlMap) {
    this.failureUrlMap.clear();
    for (Map.Entry<?, ?> entry : failureUrlMap.entrySet()) {
      Object exception = entry.getKey();
      Object url = entry.getValue();
      Assert.isInstanceOf(String.class, exception, "Exception key must be a String (the exception classname).");
      Assert.isInstanceOf(String.class, url, "URL must be a String");
      Assert.isTrue(UrlUtils.isValidRedirectUrl((String) url), () -> "Not a valid redirect URL: " + url);
      this.failureUrlMap.put((String) exception, (String) url);
    }
  }

}
