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

package infra.security.web.access.expression;

import org.jspecify.annotations.Nullable;

import java.util.List;

import infra.expression.BeanResolver;
import infra.expression.ConstructorResolver;
import infra.expression.EvaluationContext;
import infra.expression.MethodResolver;
import infra.expression.OperatorOverloader;
import infra.expression.PropertyAccessor;
import infra.expression.TypeComparator;
import infra.expression.TypeConverter;
import infra.expression.TypeLocator;
import infra.expression.TypedValue;

/**
 * An instance of {@link EvaluationContext} that delegates to another implementation.
 *
 * @author Rob Winch
 */
class DelegatingEvaluationContext implements EvaluationContext {

  private final EvaluationContext delegate;

  DelegatingEvaluationContext(EvaluationContext delegate) {
    this.delegate = delegate;
  }

  @Override
  public TypedValue getRootObject() {
    return this.delegate.getRootObject();
  }

  @Override
  public List<ConstructorResolver> getConstructorResolvers() {
    return this.delegate.getConstructorResolvers();
  }

  @Override
  public List<MethodResolver> getMethodResolvers() {
    return this.delegate.getMethodResolvers();
  }

  @Override
  public List<PropertyAccessor> getPropertyAccessors() {
    return this.delegate.getPropertyAccessors();
  }

  @Override
  public TypeLocator getTypeLocator() {
    return this.delegate.getTypeLocator();
  }

  @Override
  public TypeConverter getTypeConverter() {
    return this.delegate.getTypeConverter();
  }

  @Override
  public TypeComparator getTypeComparator() {
    return this.delegate.getTypeComparator();
  }

  @Override
  public OperatorOverloader getOperatorOverloader() {
    return this.delegate.getOperatorOverloader();
  }

  @Override
  public @Nullable BeanResolver getBeanResolver() {
    return this.delegate.getBeanResolver();
  }

  @Override
  public void setVariable(String name, @Nullable Object value) {
    this.delegate.setVariable(name, value);
  }

  @Override
  public @Nullable Object lookupVariable(String name) {
    return this.delegate.lookupVariable(name);
  }

}
