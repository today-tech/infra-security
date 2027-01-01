/*
 * Copyright 2026 - 2027 the TODAY authors.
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

package infra.security.util;

import org.jspecify.annotations.Nullable;

import java.security.cert.X509Certificate;

import infra.core.AttributeAccessor;

/**
 * Access to the client certificate chain supplied by a trusted TLS transport.
 * The transport is responsible for peer verification. Request headers must never
 * be copied into this attribute as proof of client authentication.
 */
public final class X509ClientCertificates {

  /** Exchange attribute containing an {@code X509Certificate[]} with the leaf first. */
  public static final String ATTRIBUTE = "web.request.X509Certificate";

  private X509ClientCertificates() {
  }

  /**
   * Return the complete peer chain, or {@code null} for a missing, empty or malformed chain.
   */
  public static X509Certificate @Nullable [] getChain(AttributeAccessor exchange) {
    if (!(exchange.getAttribute(ATTRIBUTE) instanceof X509Certificate[] chain) || chain.length == 0) {
      return null;
    }
    for (X509Certificate certificate : chain) {
      if (certificate == null) {
        return null;
      }
    }
    return chain;
  }

  /**
   * Return the client certificate, or {@code null} if no complete peer chain is available.
   */
  public static @Nullable X509Certificate getClientCertificate(AttributeAccessor exchange) {
    X509Certificate[] chain = getChain(exchange);
    return (chain != null) ? chain[0] : null;
  }

}
