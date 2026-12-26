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

package infra.security.authorization.event;

import java.io.Serial;
import java.util.function.Supplier;

import infra.context.ApplicationEvent;
import infra.core.ResolvableType;
import infra.core.ResolvableTypeProvider;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;

/**
 * An {@link ApplicationEvent} which indicates successful authorization.
 *
 * @author Parikshit Dutta
 * @author Josh Cummings
 */
public class AuthorizationGrantedEvent<T> extends AuthorizationEvent implements ResolvableTypeProvider {

  @Serial
  private static final long serialVersionUID = -8690818228055810339L;

  public AuthorizationGrantedEvent(Supplier<Authentication> authentication, T object, AuthorizationResult result) {
    super(authentication, object, result);
  }

  /**
   * Get the object to which access was requested
   *
   * @return the object to which access was requested
   */
  @Override
  @SuppressWarnings("unchecked")
  public T getObject() {
    return (T) getSource();
  }

  /**
   * Get {@link ResolvableType} of this class.
   *
   * @return {@link ResolvableType}
   */
  @Override
  public ResolvableType getResolvableType() {
    return ResolvableType.forClassWithGenerics(getClass(), ResolvableType.forInstance(getObject()));
  }

}
