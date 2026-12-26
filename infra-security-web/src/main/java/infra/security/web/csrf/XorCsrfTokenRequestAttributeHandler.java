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

package infra.security.web.csrf;

import org.jspecify.annotations.Nullable;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.function.Supplier;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.crypto.codec.Utf8;
import infra.web.ServerHttpExchange;

/**
 * An implementation of the {@link CsrfTokenRequestHandler} interface that is capable of
 * masking the value of the {@link CsrfToken} on each request and resolving the raw token
 * value from the masked value as either a header or parameter value of the request.
 *
 * @author Steve Riesenberg
 * @author Yoobin Yoon
 */
public final class XorCsrfTokenRequestAttributeHandler extends CsrfTokenRequestAttributeHandler {

  private static final Logger logger = LoggerFactory.getLogger(XorCsrfTokenRequestAttributeHandler.class);

  private SecureRandom secureRandom = new SecureRandom();

  /**
   * Specifies the {@code SecureRandom} used to generate random bytes that are used to
   * mask the value of the {@link CsrfToken} on each request.
   *
   * @param secureRandom the {@code SecureRandom} to use to generate random bytes
   */
  public void setSecureRandom(SecureRandom secureRandom) {
    Assert.notNull(secureRandom, "secureRandom is required");
    this.secureRandom = secureRandom;
  }

  @Override
  public void handle(ServerHttpExchange request, Supplier<CsrfToken> deferredCsrfToken) {
    Assert.notNull(request, "request is required");
    Assert.notNull(deferredCsrfToken, "deferredCsrfToken is required");
    Supplier<CsrfToken> updatedCsrfToken = deferCsrfTokenUpdate(deferredCsrfToken);
    super.handle(request, updatedCsrfToken);
  }

  private Supplier<CsrfToken> deferCsrfTokenUpdate(Supplier<CsrfToken> csrfTokenSupplier) {
    return new CachedCsrfTokenSupplier(() -> {
      CsrfToken csrfToken = csrfTokenSupplier.get();
      Assert.state(csrfToken != null, "csrfToken supplier returned null");
      String updatedToken = createXoredCsrfToken(this.secureRandom, csrfToken.getToken());
      return new DefaultCsrfToken(csrfToken.getHeaderName(), csrfToken.getParameterName(), updatedToken);
    });
  }

  @Override
  public @Nullable String resolveCsrfTokenValue(ServerHttpExchange request, CsrfToken csrfToken) {
    String actualToken = super.resolveCsrfTokenValue(request, csrfToken);
    if (actualToken == null) {
      return null;
    }
    return getTokenValue(actualToken, csrfToken.getToken());
  }

  private static @Nullable String getTokenValue(String actualToken, String token) {
    byte[] actualBytes;
    try {
      actualBytes = Base64.getUrlDecoder().decode(actualToken);
    }
    catch (Exception ex) {
      logger.trace("Not returning the CSRF token since it's not Base64-encoded", ex);
      return null;
    }

    byte[] tokenBytes = Utf8.encode(token);
    int tokenSize = tokenBytes.length;
    if (actualBytes.length != tokenSize * 2) {
      logger.trace("Not returning the CSRF token since its Base64-decoded length ({}) is not equal to ({})",
              actualBytes.length, tokenSize * 2);
      return null;
    }

    // extract token and random bytes
    byte[] xoredCsrf = new byte[tokenSize];
    byte[] randomBytes = new byte[tokenSize];

    System.arraycopy(actualBytes, 0, randomBytes, 0, tokenSize);
    System.arraycopy(actualBytes, tokenSize, xoredCsrf, 0, tokenSize);

    byte[] csrfBytes = xorCsrf(randomBytes, xoredCsrf);
    return Utf8.decode(csrfBytes);
  }

  private static String createXoredCsrfToken(SecureRandom secureRandom, String token) {
    byte[] tokenBytes = Utf8.encode(token);
    byte[] randomBytes = new byte[tokenBytes.length];
    secureRandom.nextBytes(randomBytes);

    byte[] xoredBytes = xorCsrf(randomBytes, tokenBytes);
    byte[] combinedBytes = new byte[tokenBytes.length + randomBytes.length];
    System.arraycopy(randomBytes, 0, combinedBytes, 0, randomBytes.length);
    System.arraycopy(xoredBytes, 0, combinedBytes, randomBytes.length, xoredBytes.length);

    return Base64.getUrlEncoder().encodeToString(combinedBytes);
  }

  private static byte[] xorCsrf(byte[] randomBytes, byte[] csrfBytes) {
    Assert.isTrue(randomBytes.length == csrfBytes.length, "arrays must be equal length");
    int len = csrfBytes.length;
    byte[] xoredCsrf = new byte[len];
    System.arraycopy(csrfBytes, 0, xoredCsrf, 0, len);
    for (int i = 0; i < len; i++) {
      xoredCsrf[i] ^= randomBytes[i];
    }
    return xoredCsrf;
  }

  private static final class CachedCsrfTokenSupplier implements Supplier<CsrfToken> {

    private final Supplier<CsrfToken> delegate;

    private @Nullable CsrfToken csrfToken;

    private CachedCsrfTokenSupplier(Supplier<CsrfToken> delegate) {
      this.delegate = delegate;
    }

    @Override
    public CsrfToken get() {
      if (this.csrfToken == null) {
        this.csrfToken = this.delegate.get();
      }
      return this.csrfToken;
    }

  }

}
