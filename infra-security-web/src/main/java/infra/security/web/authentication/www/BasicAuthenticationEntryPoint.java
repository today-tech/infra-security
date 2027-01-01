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

package infra.security.web.authentication.www;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import infra.beans.factory.InitializingBean;
import infra.http.HttpStatus;
import infra.util.Assert;
import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.web.ServerHttpExchange;

/**
 * Used by the <code>ExceptionTranslationFilter</code> to commence authentication via the
 * {@link BasicAuthenticationFilter}.
 * <p>
 * Once a user agent is authenticated using BASIC authentication, logout requires that the
 * browser be closed or an unauthorized (401) header be sent. The simplest way of
 * achieving the latter is to call the
 * {@link #commence(ServerHttpExchange, AuthenticationException)}
 * method below. This will indicate to the browser its credentials are no longer
 * authorized, causing it to prompt the user to login again.
 *
 * @author Ben Alex
 * @author Andrey Litvitski
 */
public class BasicAuthenticationEntryPoint implements AuthenticationEntryPoint, InitializingBean {

  private @Nullable String realmName;

  private @Nullable Charset charset = StandardCharsets.UTF_8;

  @Override
  public void afterPropertiesSet() {
    Assert.hasText(this.realmName, "realmName must be specified");
  }

  @Override
  public void commence(ServerHttpExchange context, AuthenticationException authException) throws IOException {
    String header = "Basic realm=\"" + this.realmName + "\"";
    if (this.charset != null) {
      header += ", charset=\"" + this.charset.name() + "\"";
    }
    // sendError resets the response, including the authentication challenge, on Netty.
    context.setStatus(HttpStatus.UNAUTHORIZED.value());
    context.setHeader("WWW-Authenticate", header);
  }

  public @Nullable String getRealmName() {
    return this.realmName;
  }

  public void setRealmName(String realmName) {
    this.realmName = realmName;
  }

  /**
   * Sets the charset to include in the {@code WWW-Authenticate} response header. By
   * default, it is set to {@link StandardCharsets#UTF_8}. Set to {@code null} to omit
   * the charset attribute from the header. As per RFC 7617, only UTF-8 is permitted.
   *
   * @param charset the charset to use ({@link StandardCharsets#UTF_8} is the only
   * accepted value), or {@code null} to remove the charset attribute
   */
  public void setCharset(@Nullable Charset charset) {
    Assert.isTrue(charset == null || StandardCharsets.UTF_8.equals(charset),
            "RFC 7617 only permits UTF-8 as the charset for Basic authentication");
    this.charset = charset;
  }

}
