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

package infra.security.web.webauthn.authentication;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;

import infra.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * A {@link PublicKeyCredentialRequestOptionsRepository} that stores the
 * {@link PublicKeyCredentialRequestOptions} in the
 * {@link infra.session.Session}.
 *
 * @author Rob Winch
 */
public class HttpSessionPublicKeyCredentialRequestOptionsRepository implements PublicKeyCredentialRequestOptionsRepository {

  static final String DEFAULT_ATTR_NAME = PublicKeyCredentialRequestOptionsRepository.class.getName()
          .concat(".ATTR_NAME");

  private String attrName = DEFAULT_ATTR_NAME;

  @Override
  public void save(ServerHttpExchange request, @Nullable PublicKeyCredentialRequestOptions options) {
    Session session = request.getSession();
    session.setAttribute(this.attrName, options);
  }

  @Override
  public @Nullable PublicKeyCredentialRequestOptions load(ServerHttpExchange request) {
    Session session = request.getSession(false);
    if (session == null) {
      return null;
    }
    return (PublicKeyCredentialRequestOptions) session.getAttribute(this.attrName);
  }

  public void setAttrName(String attrName) {
    Assert.notNull(attrName, "attrName is required");
    this.attrName = attrName;
  }

}
