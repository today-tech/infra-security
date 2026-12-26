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

import java.util.function.Supplier;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.web.ServerHttpExchange;

/**
 * An implementation of the {@link CsrfTokenRequestHandler} interface that is capable of
 * making the {@link CsrfToken} available as a request attribute and resolving the token
 * value as either a header or parameter value of the request.
 *
 * @author Steve Riesenberg
 * @author Yoobin Yoon
 * @author Andrey Litvitski
 */
public class CsrfTokenRequestAttributeHandler implements CsrfTokenRequestHandler {

  private static final Logger logger = LoggerFactory.getLogger(CsrfTokenRequestAttributeHandler.class);

  private @Nullable String csrfRequestAttributeName = "_csrf";

  /**
   * The {@link CsrfToken} is available as a request attribute named
   * {@code CsrfToken.class.getName()}. By default, an additional request attribute that
   * is the same as {@link CsrfToken#getParameterName()} is set. This attribute allows
   * overriding the additional attribute.
   *
   * @param csrfRequestAttributeName the name of an additional request attribute with
   * the value of the CsrfToken. Default is {@link CsrfToken#getParameterName()}
   */
  public final void setCsrfRequestAttributeName(@Nullable String csrfRequestAttributeName) {
    this.csrfRequestAttributeName = csrfRequestAttributeName;
  }

  @Override
  public void handle(ServerHttpExchange request, Supplier<CsrfToken> deferredCsrfToken) {
    Assert.notNull(request, "request is required");
    Assert.notNull(deferredCsrfToken, "deferredCsrfToken is required");

    CsrfToken csrfToken = new SupplierCsrfToken(deferredCsrfToken);
    request.setAttribute(CsrfToken.class.getName(), csrfToken);
    String csrfAttrName = (this.csrfRequestAttributeName != null) ? this.csrfRequestAttributeName
            : csrfToken.getParameterName();
    request.setAttribute(csrfAttrName, csrfToken);

    logger.trace("Wrote a CSRF token to the following request attributes: [{}, {}]", csrfAttrName, CsrfToken.class.getName());
  }

  @SuppressWarnings("serial")
  private static final class SupplierCsrfToken implements CsrfToken {

    private final Supplier<CsrfToken> csrfTokenSupplier;

    private SupplierCsrfToken(Supplier<CsrfToken> csrfTokenSupplier) {
      this.csrfTokenSupplier = csrfTokenSupplier;
    }

    @Override
    public String getHeaderName() {
      return getDelegate().getHeaderName();
    }

    @Override
    public String getParameterName() {
      return getDelegate().getParameterName();
    }

    @Override
    public String getToken() {
      return getDelegate().getToken();
    }

    private CsrfToken getDelegate() {
      CsrfToken delegate = this.csrfTokenSupplier.get();
      if (delegate == null) {
        throw new IllegalStateException("csrfTokenSupplier returned null delegate");
      }
      return delegate;
    }

  }

}
