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

package infra.security.web.authentication.www;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.Base64;

import infra.beans.factory.InitializingBean;
import infra.core.Ordered;
import infra.http.HttpStatus;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.web.ServerHttpExchange;

/**
 * Used by the <code>SecurityEnforcementFilter</code> to commence authentication via the
 * {@link DigestAuthenticationFilter}.
 * <p>
 * The nonce sent back to the user agent will be valid for the period indicated by
 * {@link #setNonceValiditySeconds(int)}. By default this is 300 seconds. Shorter times
 * should be used if replay attacks are a major concern. Larger values can be used if
 * performance is a greater concern. This class correctly presents the
 * <code>stale=true</code> header when the nonce has expired, so properly implemented user
 * agents will automatically renegotiate with a new nonce value (i.e. without presenting a
 * new password dialog box to the user).
 *
 * @author Ben Alex
 */
public class DigestAuthenticationEntryPoint implements AuthenticationEntryPoint, InitializingBean, Ordered {

  private static final Logger logger = LoggerFactory.getLogger(DigestAuthenticationEntryPoint.class);

  private @Nullable String key;

  private @Nullable String realmName;

  private int nonceValiditySeconds = 300;

  private int order = Integer.MAX_VALUE; // ~ default

  @Override
  public int getOrder() {
    return this.order;
  }

  public void setOrder(int order) {
    this.order = order;
  }

  @Override
  public void afterPropertiesSet() {
    Assert.hasLength(this.realmName, "realmName must be specified");
    Assert.hasLength(this.key, "key must be specified");
  }

  @Override
  public void commence(ServerHttpExchange context, AuthenticationException authException) throws IOException {
    // compute a nonce (do not use remote IP address due to proxy farms) format of
    // nonce is: base64(expirationTime + ":" + md5Hex(expirationTime + ":" + key))
    long expiryTime = System.currentTimeMillis() + (this.nonceValiditySeconds * 1000);
    String signatureValue = DigestAuthUtils.md5Hex(expiryTime + ":" + this.key);
    String nonceValue = expiryTime + ":" + signatureValue;
    String nonceValueBase64 = new String(Base64.getEncoder().encode(nonceValue.getBytes()));
    // qop is quality of protection, as defined by RFC 2617. We do not use opaque due
    // to IE violation of RFC 2617 in not representing opaque on subsequent requests
    // in same session.
    String authenticateHeader = "Digest realm=\"" + this.realmName + "\", " + "qop=\"auth\", nonce=\""
            + nonceValueBase64 + "\"";
    if (authException instanceof NonceExpiredException) {
      authenticateHeader = authenticateHeader + ", stale=\"true\"";
    }
    logger.debug("WWW-Authenticate header sent to user agent: {}", authenticateHeader);
    context.addHeader("WWW-Authenticate", authenticateHeader);
    context.sendError(HttpStatus.UNAUTHORIZED.value(), HttpStatus.UNAUTHORIZED.getReasonPhrase());
  }

  public @Nullable String getKey() {
    return this.key;
  }

  public int getNonceValiditySeconds() {
    return this.nonceValiditySeconds;
  }

  public @Nullable String getRealmName() {
    return this.realmName;
  }

  public void setKey(String key) {
    this.key = key;
  }

  public void setNonceValiditySeconds(int nonceValiditySeconds) {
    this.nonceValiditySeconds = nonceValiditySeconds;
  }

  public void setRealmName(String realmName) {
    this.realmName = realmName;
  }

}
