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

package infra.security.oauth2.core;

import org.jspecify.annotations.Nullable;

import java.io.Serializable;

import infra.util.Assert;

/**
 * The authentication method used when authenticating the client with the authorization
 * server.
 *
 * @author Joe Grandja
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc6749#section-2.3">Section
 * 2.3 Client Authentication</a>
 */
public final class ClientAuthenticationMethod implements Serializable {

  private static final long serialVersionUID = 1L;

  public static final ClientAuthenticationMethod CLIENT_SECRET_BASIC = new ClientAuthenticationMethod(
          "client_secret_basic");

  public static final ClientAuthenticationMethod CLIENT_SECRET_POST = new ClientAuthenticationMethod(
          "client_secret_post");

  public static final ClientAuthenticationMethod CLIENT_SECRET_JWT = new ClientAuthenticationMethod(
          "client_secret_jwt");

  public static final ClientAuthenticationMethod PRIVATE_KEY_JWT = new ClientAuthenticationMethod("private_key_jwt");

  public static final ClientAuthenticationMethod NONE = new ClientAuthenticationMethod("none");

  public static final ClientAuthenticationMethod TLS_CLIENT_AUTH = new ClientAuthenticationMethod("tls_client_auth");

  public static final ClientAuthenticationMethod SELF_SIGNED_TLS_CLIENT_AUTH = new ClientAuthenticationMethod(
          "self_signed_tls_client_auth");

  private final String value;

  /**
   * Constructs a {@code ClientAuthenticationMethod} using the provided value.
   *
   * @param value the value of the client authentication method
   */
  public ClientAuthenticationMethod(String value) {
    Assert.hasText(value, "value cannot be empty");
    this.value = value;
  }

  /**
   * Returns the value of the client authentication method.
   *
   * @return the value of the client authentication method
   */
  public String getValue() {
    return this.value;
  }

  static ClientAuthenticationMethod[] methods() {
    return new ClientAuthenticationMethod[] { CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, CLIENT_SECRET_JWT,
            PRIVATE_KEY_JWT, NONE, TLS_CLIENT_AUTH, SELF_SIGNED_TLS_CLIENT_AUTH };
  }

  /**
   * A factory to construct a {@link ClientAuthenticationMethod} based on a string,
   * returning any constant value that matches.
   *
   * @param method the client authentication method
   * @return a {@link ClientAuthenticationMethod}; specifically the corresponding
   * constant, if any
   */
  public static ClientAuthenticationMethod valueOf(String method) {
    for (ClientAuthenticationMethod m : methods()) {
      if (m.getValue().equals(method)) {
        return m;
      }
    }
    return new ClientAuthenticationMethod(method);
  }

  @Override
  public boolean equals(@Nullable Object obj) {
    if (this == obj) {
      return true;
    }
    if (obj == null || this.getClass() != obj.getClass()) {
      return false;
    }
    ClientAuthenticationMethod that = (ClientAuthenticationMethod) obj;
    return getValue().equals(that.getValue());
  }

  @Override
  public int hashCode() {
    return getValue().hashCode();
  }

  @Override
  public String toString() {
    return this.value;
  }

}
