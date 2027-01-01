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

package infra.security.authorization.method;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import infra.security.authorization.AuthorizationDeniedException;

/**
 * Annotation for specifying handling behavior when an authorization denied happens in
 * method security or an
 * {@link AuthorizationDeniedException} is
 * thrown during method invocation
 *
 * @author Marcus da Coregio
 * @see AuthorizationManagerAfterMethodInterceptor
 * @see AuthorizationManagerBeforeMethodInterceptor
 */
@Target({ ElementType.METHOD, ElementType.TYPE })
@Retention(RetentionPolicy.RUNTIME)
@Inherited
@Documented
public @interface HandleAuthorizationDenied {

  /**
   * The {@link MethodAuthorizationDeniedHandler} used to handle denied authorization
   * results
   *
   * @return the handler type to use when authorization is denied
   */
  Class<? extends MethodAuthorizationDeniedHandler> handlerClass() default ThrowingMethodAuthorizationDeniedHandler.class;

}
