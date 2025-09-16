from flask import Flask, request, jsonify, session, send_from_directory, render_template
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from datetime import datetime, timedelta
import os
from functools import wraps
import re

# Initialize Flask app
# Set template_folder and static_folder so the existing static HTML in `templets/` is served
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'templets')
app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=TEMPLATE_DIR, static_url_path='')
STATIC_DIR = os.path.join(BASE_DIR, 'static')

# Configuration
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'your-secret-key-here')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///fnb_shop.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-string')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(days=1)

# Initialize extensions
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)
CORS(app, supports_credentials=True)

# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(50), nullable=False)
    last_name = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    phone = db.Column(db.String(20), nullable=True)
    address = db.Column(db.Text, nullable=True)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    orders = db.relationship('Order', backref='user', lazy=True)
    cart_items = db.relationship('CartItem', backref='user', lazy=True)

class Category(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False, unique=True)
    description = db.Column(db.Text)
    
    products = db.relationship('Product', backref='category', lazy=True)

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Numeric(10, 2), nullable=False)
    image_url = db.Column(db.String(200))
    stock_quantity = db.Column(db.Integer, default=0)
    category_id = db.Column(db.Integer, db.ForeignKey('category.id'), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    cart_items = db.relationship('CartItem', backref='product', lazy=True)
    order_items = db.relationship('OrderItem', backref='product', lazy=True)

class CartItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False, default=1)
    added_at = db.Column(db.DateTime, default=datetime.utcnow)

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    total_amount = db.Column(db.Numeric(10, 2), nullable=False)
    status = db.Column(db.String(20), default='pending')  # pending, processing, shipped, delivered, cancelled
    shipping_address = db.Column(db.Text, nullable=False)
    payment_method = db.Column(db.String(50), nullable=False)
    payment_status = db.Column(db.String(20), default='pending')  # pending, paid, failed
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    items = db.relationship('OrderItem', backref='order', lazy=True)

class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    price = db.Column(db.Numeric(10, 2), nullable=False)  # Price at time of order

class ContactMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(50), nullable=False)
    last_name = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    phone = db.Column(db.String(20))
    subject = db.Column(db.String(100), nullable=False)
    message = db.Column(db.Text, nullable=False)
    newsletter_subscription = db.Column(db.Boolean, default=False)
    status = db.Column(db.String(20), default='unread')  # unread, read, replied
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# Utility functions
def validate_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        if not user or not user.is_admin:
            return jsonify({'message': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated

# Routes

# Auth Routes
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        
        # Validation
        required_fields = ['firstName', 'lastName', 'email', 'password']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'message': f'{field} is required'}), 400
        
        if not validate_email(data['email']):
            return jsonify({'message': 'Invalid email format'}), 400
        
        if len(data['password']) < 6:
            return jsonify({'message': 'Password must be at least 6 characters'}), 400
        
        # Check if user exists
        if User.query.filter_by(email=data['email']).first():
            return jsonify({'message': 'Email already registered'}), 400
        
        # Create new user
        password_hash = bcrypt.generate_password_hash(data['password']).decode('utf-8')
        user = User(
            first_name=data['firstName'],
            last_name=data['lastName'],
            email=data['email'],
            password_hash=password_hash,
            phone=data.get('phone'),
            address=data.get('address')
        )
        
        db.session.add(user)
        db.session.commit()
        
        # Create access token
        access_token = create_access_token(identity=user.email)
        
        return jsonify({
            'message': 'Registration successful',
            'access_token': access_token,
            'user': {
                'id': user.id,
                'firstName': user.first_name,
                'lastName': user.last_name,
                'email': user.email,
                'phone': user.phone,
                'address': user.address
            }
        }), 201
        
    except Exception as e:
        return jsonify({'message': 'Registration failed', 'error': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        
        if not data.get('email') or not data.get('password'):
            return jsonify({'message': 'Email and password are required'}), 400
        
        user = User.query.filter_by(email=data['email']).first()
        
        if user and bcrypt.check_password_hash(user.password_hash, data['password']):
            access_token = create_access_token(identity=user.email)
            return jsonify({
                'message': 'Login successful',
                'access_token': access_token,
                'user': {
                    'id': user.id,
                    'firstName': user.first_name,
                    'lastName': user.last_name,
                    'email': user.email,
                    'phone': user.phone,
                    'address': user.address,
                    'isAdmin': user.is_admin
                }
            }), 200
        else:
            return jsonify({'message': 'Invalid credentials'}), 401
            
    except Exception as e:
        return jsonify({'message': 'Login failed', 'error': str(e)}), 500

@app.route('/api/profile', methods=['GET'])
@jwt_required()
def get_profile():
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        
        if not user:
            return jsonify({'message': 'User not found'}), 404
        
        return jsonify({
            'user': {
                'id': user.id,
                'firstName': user.first_name,
                'lastName': user.last_name,
                'email': user.email,
                'phone': user.phone,
                'address': user.address,
                'isAdmin': user.is_admin
            }
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get profile', 'error': str(e)}), 500

@app.route('/api/profile', methods=['PUT'])
@jwt_required()
def update_profile():
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        data = request.get_json()
        
        if not user:
            return jsonify({'message': 'User not found'}), 404
        
        # Update fields if provided
        if data.get('firstName'):
            user.first_name = data['firstName']
        if data.get('lastName'):
            user.last_name = data['lastName']
        if data.get('phone'):
            user.phone = data['phone']
        if data.get('address'):
            user.address = data['address']
        
        db.session.commit()
        
        return jsonify({
            'message': 'Profile updated successfully',
            'user': {
                'id': user.id,
                'firstName': user.first_name,
                'lastName': user.last_name,
                'email': user.email,
                'phone': user.phone,
                'address': user.address
            }
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to update profile', 'error': str(e)}), 500

# Product Routes
@app.route('/api/products', methods=['GET'])
def get_products():
    try:
        category_filter = request.args.get('category')
        search = request.args.get('search')
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 12))
        
        query = Product.query.filter_by(is_active=True)
        
        if category_filter:
            query = query.join(Category).filter(Category.name.ilike(f'%{category_filter}%'))
        
        if search:
            query = query.filter(Product.name.ilike(f'%{search}%'))
        
        products = query.paginate(page=page, per_page=per_page, error_out=False)
        
        return jsonify({
            'products': [{
                'id': p.id,
                'name': p.name,
                'description': p.description,
                'price': float(p.price),
                'image_url': p.image_url,
                'stock_quantity': p.stock_quantity,
                'category': p.category.name
            } for p in products.items],
            'total': products.total,
            'pages': products.pages,
            'current_page': page
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get products', 'error': str(e)}), 500

@app.route('/api/products/<int:product_id>', methods=['GET'])
def get_product(product_id):
    try:
        product = Product.query.filter_by(id=product_id, is_active=True).first()
        
        if not product:
            return jsonify({'message': 'Product not found'}), 404
        
        return jsonify({
            'product': {
                'id': product.id,
                'name': product.name,
                'description': product.description,
                'price': float(product.price),
                'image_url': product.image_url,
                'stock_quantity': product.stock_quantity,
                'category': product.category.name
            }
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get product', 'error': str(e)}), 500

@app.route('/api/categories', methods=['GET'])
def get_categories():
    try:
        categories = Category.query.all()
        return jsonify({
            'categories': [{
                'id': c.id,
                'name': c.name,
                'description': c.description
            } for c in categories]
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get categories', 'error': str(e)}), 500

# Cart Routes
@app.route('/api/cart', methods=['GET'])
@jwt_required()
def get_cart():
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        
        cart_items = CartItem.query.filter_by(user_id=user.id).join(Product).all()
        
        total = sum(float(item.product.price) * item.quantity for item in cart_items)
        
        return jsonify({
            'cart_items': [{
                'id': item.id,
                'product': {
                    'id': item.product.id,
                    'name': item.product.name,
                    'price': float(item.product.price),
                    'image_url': item.product.image_url
                },
                'quantity': item.quantity,
                'subtotal': float(item.product.price) * item.quantity
            } for item in cart_items],
            'total': total
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get cart', 'error': str(e)}), 500

@app.route('/api/cart', methods=['POST'])
@jwt_required()
def add_to_cart():
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        data = request.get_json()
        
        product_id = data.get('product_id')
        quantity = data.get('quantity', 1)
        
        if not product_id:
            return jsonify({'message': 'Product ID is required'}), 400
        
        product = Product.query.filter_by(id=product_id, is_active=True).first()
        if not product:
            return jsonify({'message': 'Product not found'}), 404
        
        if product.stock_quantity < quantity:
            return jsonify({'message': 'Insufficient stock'}), 400
        
        # Check if item already in cart
        existing_item = CartItem.query.filter_by(user_id=user.id, product_id=product_id).first()
        
        if existing_item:
            existing_item.quantity += quantity
        else:
            cart_item = CartItem(user_id=user.id, product_id=product_id, quantity=quantity)
            db.session.add(cart_item)
        
        db.session.commit()
        
        return jsonify({'message': 'Item added to cart'}), 201
        
    except Exception as e:
        return jsonify({'message': 'Failed to add to cart', 'error': str(e)}), 500

@app.route('/api/cart/<int:item_id>', methods=['PUT'])
@jwt_required()
def update_cart_item(item_id):
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        data = request.get_json()
        
        cart_item = CartItem.query.filter_by(id=item_id, user_id=user.id).first()
        if not cart_item:
            return jsonify({'message': 'Cart item not found'}), 404
        
        quantity = data.get('quantity')
        if quantity is None or quantity < 1:
            return jsonify({'message': 'Invalid quantity'}), 400
        
        if cart_item.product.stock_quantity < quantity:
            return jsonify({'message': 'Insufficient stock'}), 400
        
        cart_item.quantity = quantity
        db.session.commit()
        
        return jsonify({'message': 'Cart item updated'}), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to update cart item', 'error': str(e)}), 500

@app.route('/api/cart/<int:item_id>', methods=['DELETE'])
@jwt_required()
def remove_from_cart(item_id):
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        
        cart_item = CartItem.query.filter_by(id=item_id, user_id=user.id).first()
        if not cart_item:
            return jsonify({'message': 'Cart item not found'}), 404
        
        db.session.delete(cart_item)
        db.session.commit()
        
        return jsonify({'message': 'Item removed from cart'}), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to remove from cart', 'error': str(e)}), 500

# Order Routes
@app.route('/api/orders', methods=['GET'])
@jwt_required()
def get_orders():
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        
        orders = Order.query.filter_by(user_id=user.id).order_by(Order.created_at.desc()).all()
        
        return jsonify({
            'orders': [{
                'id': order.id,
                'total_amount': float(order.total_amount),
                'status': order.status,
                'payment_status': order.payment_status,
                'created_at': order.created_at.isoformat(),
                'items': [{
                    'product_name': item.product.name,
                    'quantity': item.quantity,
                    'price': float(item.price)
                } for item in order.items]
            } for order in orders]
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get orders', 'error': str(e)}), 500

@app.route('/api/orders', methods=['POST'])
@jwt_required()
def create_order():
    try:
        current_user = get_jwt_identity()
        user = User.query.filter_by(email=current_user).first()
        data = request.get_json()
        
        # Get cart items
        cart_items = CartItem.query.filter_by(user_id=user.id).join(Product).all()
        
        if not cart_items:
            return jsonify({'message': 'Cart is empty'}), 400
        
        # Validate required fields
        required_fields = ['shipping_address', 'payment_method']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'message': f'{field} is required'}), 400
        
        # Calculate total
        total_amount = sum(float(item.product.price) * item.quantity for item in cart_items)
        
        # Create order
        order = Order(
            user_id=user.id,
            total_amount=total_amount,
            shipping_address=data['shipping_address'],
            payment_method=data['payment_method'],
            notes=data.get('notes')
        )
        
        db.session.add(order)
        db.session.flush()  # Get order ID
        
        # Create order items and update stock
        for cart_item in cart_items:
            if cart_item.product.stock_quantity < cart_item.quantity:
                db.session.rollback()
                return jsonify({'message': f'Insufficient stock for {cart_item.product.name}'}), 400
            
            order_item = OrderItem(
                order_id=order.id,
                product_id=cart_item.product_id,
                quantity=cart_item.quantity,
                price=cart_item.product.price
            )
            
            # Update stock
            cart_item.product.stock_quantity -= cart_item.quantity
            
            db.session.add(order_item)
        
        # Clear cart
        for cart_item in cart_items:
            db.session.delete(cart_item)
        
        db.session.commit()
        
        return jsonify({
            'message': 'Order created successfully',
            'order_id': order.id,
            'total_amount': float(order.total_amount)
        }), 201
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'message': 'Failed to create order', 'error': str(e)}), 500

# Contact Routes
@app.route('/api/contact', methods=['POST'])
def submit_contact():
    try:
        data = request.get_json()
        
        # Validation
        required_fields = ['firstName', 'lastName', 'email', 'subject', 'message']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'message': f'{field} is required'}), 400
        
        if not validate_email(data['email']):
            return jsonify({'message': 'Invalid email format'}), 400
        
        # Create contact message
        contact_message = ContactMessage(
            first_name=data['firstName'],
            last_name=data['lastName'],
            email=data['email'],
            phone=data.get('phone'),
            subject=data['subject'],
            message=data['message'],
            newsletter_subscription=data.get('newsletter', False)
        )
        
        db.session.add(contact_message)
        db.session.commit()
        
        return jsonify({'message': 'Message sent successfully'}), 201
        
    except Exception as e:
        return jsonify({'message': 'Failed to send message', 'error': str(e)}), 500

# Admin Routes
@app.route('/api/admin/products', methods=['POST'])
@jwt_required()
@admin_required
def create_product():
    try:
        data = request.get_json()
        
        required_fields = ['name', 'description', 'price', 'category_id']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'message': f'{field} is required'}), 400
        
        product = Product(
            name=data['name'],
            description=data['description'],
            price=data['price'],
            image_url=data.get('image_url'),
            stock_quantity=data.get('stock_quantity', 0),
            category_id=data['category_id']
        )
        
        db.session.add(product)
        db.session.commit()
        
        return jsonify({'message': 'Product created successfully', 'product_id': product.id}), 201
        
    except Exception as e:
        return jsonify({'message': 'Failed to create product', 'error': str(e)}), 500

@app.route('/api/admin/orders', methods=['GET'])
@jwt_required()
@admin_required
def admin_get_orders():
    try:
        status_filter = request.args.get('status')
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 20))
        
        query = Order.query
        
        if status_filter:
            query = query.filter_by(status=status_filter)
        
        orders = query.order_by(Order.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        
        return jsonify({
            'orders': [{
                'id': order.id,
                'user': {
                    'name': f"{order.user.first_name} {order.user.last_name}",
                    'email': order.user.email
                },
                'total_amount': float(order.total_amount),
                'status': order.status,
                'payment_status': order.payment_status,
                'created_at': order.created_at.isoformat(),
                'items': [{
                    'product_name': item.product.name,
                    'quantity': item.quantity,
                    'price': float(item.price)
                } for item in order.items]
            } for order in orders.items],
            'total': orders.total,
            'pages': orders.pages,
            'current_page': page
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get orders', 'error': str(e)}), 500

@app.route('/api/admin/orders/<int:order_id>/status', methods=['PUT'])
@jwt_required()
@admin_required
def update_order_status(order_id):
    try:
        data = request.get_json()
        status = data.get('status')
        
        valid_statuses = ['pending', 'processing', 'shipped', 'delivered', 'cancelled']
        if status not in valid_statuses:
            return jsonify({'message': 'Invalid status'}), 400
        
        order = Order.query.get_or_404(order_id)
        order.status = status
        order.updated_at = datetime.utcnow()
        
        db.session.commit()
        
        return jsonify({'message': 'Order status updated successfully'}), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to update order status', 'error': str(e)}), 500

# Initialize database
def init_db():
    with app.app_context():
        db.create_all()
        
        # Create default categories if they don't exist
        categories_data = [
            {'name': 'beverages', 'description': 'Coffee, Tea, Juices and other beverages'},
            {'name': 'bakery', 'description': 'Fresh bread, pastries and baked goods'},
            {'name': 'pantry', 'description': 'Essential pantry items and ingredients'},
            {'name': 'snacks', 'description': 'Nuts, chips and other snack items'}
        ]
        
        for cat_data in categories_data:
            if not Category.query.filter_by(name=cat_data['name']).first():
                category = Category(**cat_data)
                db.session.add(category)
        
        # Create default products
        products_data = [
            # Beverages
            {'name': 'Organic Coffee Blend', 'description': 'A smooth, rich blend of organic coffee beans with notes of chocolate and caramel.', 'price': 14.99, 'category': 'beverages', 'stock': 50},
            {'name': 'Premium Green Tea', 'description': 'Hand-picked green tea leaves with a delicate flavor and natural antioxidants.', 'price': 19.99, 'category': 'beverages', 'stock': 30},
            {'name': 'Fresh Orange Juice', 'description': '100% pure orange juice, freshly squeezed and packed with vitamin C.', 'price': 7.99, 'category': 'beverages', 'stock': 25},
            
            # Bakery
            {'name': 'Artisan Sourdough Bread', 'description': 'Handcrafted sourdough bread made with traditional fermentation methods and organic flour.', 'price': 8.49, 'category': 'bakery', 'stock': 20},
            {'name': 'Butter Croissants (6-pack)', 'description': 'Flaky, buttery croissants baked fresh daily with authentic French techniques.', 'price': 12.99, 'category': 'bakery', 'stock': 15},
            {'name': 'Blueberry Muffins (4-pack)', 'description': 'Moist and fluffy muffins bursting with fresh blueberries and a hint of lemon.', 'price': 9.99, 'category': 'bakery', 'stock': 25},
            
            # Pantry
            {'name': 'Premium Honey Collection', 'description': 'Pure, raw honey harvested from sustainable apiaries, perfect for tea, baking, or straight from the jar.', 'price': 12.99, 'category': 'pantry', 'stock': 40},
            {'name': 'Organic Pasta Selection', 'description': 'Premium durum wheat pasta in various shapes, made with traditional Italian methods.', 'price': 6.99, 'category': 'pantry', 'stock': 60},
            {'name': 'Extra Virgin Olive Oil', 'description': 'Cold-pressed extra virgin olive oil from Mediterranean olives, perfect for cooking and dressing.', 'price': 24.99, 'category': 'pantry', 'stock': 35},
            
            # Snacks
            {'name': 'Mixed Nuts & Seeds', 'description': 'A premium blend of almonds, walnuts, cashews, and pumpkin seeds, lightly salted.', 'price': 15.99, 'category': 'snacks', 'stock': 45},
            {'name': 'Artisan Dark Chocolate', 'description': '70% cacao dark chocolate bar made from single-origin beans with subtle fruity notes.', 'price': 8.99, 'category': 'snacks', 'stock': 30},
            {'name': 'Gourmet Potato Chips', 'description': 'Kettle-cooked potato chips made from locally sourced potatoes with sea salt.', 'price': 5.99, 'category': 'snacks', 'stock': 55}
        ]
        
        for product_data in products_data:
            category = Category.query.filter_by(name=product_data['category']).first()
            if category and not Product.query.filter_by(name=product_data['name']).first():
                product = Product(
                    name=product_data['name'],
                    description=product_data['description'],
                    price=product_data['price'],
                    category_id=category.id,
                    stock_quantity=product_data['stock'],
                    image_url=f"assets/images/{product_data['name']}.jpg"
                )
                db.session.add(product)
        
        # Create admin user if it doesn't exist
        admin_email = 'admin@deliciousbites.com'
        if not User.query.filter_by(email=admin_email).first():
            admin_user = User(
                first_name='Admin',
                last_name='User',
                email=admin_email,
                password_hash=bcrypt.generate_password_hash('admin123').decode('utf-8'),
                is_admin=True
            )
            db.session.add(admin_user)
        
        db.session.commit()
        print("Database initialized successfully!")

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'message': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return jsonify({'message': 'Internal server error'}), 500

@app.errorhandler(400)
def bad_request(error):
    return jsonify({'message': 'Bad request'}), 400

# Health check endpoint
@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'healthy', 'timestamp': datetime.utcnow().isoformat()}), 200


# Simple page routes to serve the frontend templates
@app.route('/', methods=['GET'])
def serve_index():
    # index.html lives in the `templets/` folder
    return send_from_directory(TEMPLATE_DIR, 'index.html')


@app.route('/products', methods=['GET'])
def serve_products():
    return send_from_directory(TEMPLATE_DIR, 'products.html')


@app.route('/about', methods=['GET'])
def serve_about():
    return send_from_directory(TEMPLATE_DIR, 'about.html')


@app.route('/contact', methods=['GET'])
def serve_contact():
    return send_from_directory(TEMPLATE_DIR, 'contact.html')


# Serve other static files (css, js, images) from the `templets/` folder
@app.route('/assets/<path:filename>')
def serve_assets(filename):
    # Prefer static/assets (where project images actually live), then fallback to templets/assets
    static_assets_dir = os.path.join(STATIC_DIR, 'assets')
    template_assets_dir = os.path.join(TEMPLATE_DIR, 'assets')

    # Try static/assets first
    static_path = os.path.join(static_assets_dir, filename)
    if os.path.exists(static_path):
        return send_from_directory(static_assets_dir, filename)

    # Fallback to templates/assets
    template_path = os.path.join(template_assets_dir, filename)
    if os.path.exists(template_path):
        return send_from_directory(template_assets_dir, filename)

    # If not found, return 404
    return jsonify({'message': 'Asset not found'}), 404


# Serve CSS files from the `static/css` folder (templates reference css/style.css)
@app.route('/css/<path:filename>')
def serve_css(filename):
    css_dir = os.path.join(STATIC_DIR, 'css')
    return send_from_directory(css_dir, filename)


# Generic static file route (optional) for other static assets placed under `static/`
@app.route('/static/<path:filename>')
def serve_static(filename):
    return send_from_directory(STATIC_DIR, filename)

# Search endpoint
@app.route('/api/search', methods=['GET'])
def search():
    try:
        query = request.args.get('q', '').strip()
        category = request.args.get('category')
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 12))
        
        if not query:
            return jsonify({'message': 'Search query is required'}), 400
        
        # Search in products
        product_query = Product.query.filter(
            Product.is_active == True,
            db.or_(
                Product.name.ilike(f'%{query}%'),
                Product.description.ilike(f'%{query}%')
            )
        )
        
        if category:
            product_query = product_query.join(Category).filter(Category.name == category)
        
        products = product_query.paginate(page=page, per_page=per_page, error_out=False)
        
        return jsonify({
            'products': [{
                'id': p.id,
                'name': p.name,
                'description': p.description,
                'price': float(p.price),
                'image_url': p.image_url,
                'stock_quantity': p.stock_quantity,
                'category': p.category.name
            } for p in products.items],
            'total': products.total,
            'pages': products.pages,
            'current_page': page,
            'query': query
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Search failed', 'error': str(e)}), 500

# Newsletter subscription endpoint
@app.route('/api/newsletter/subscribe', methods=['POST'])
def subscribe_newsletter():
    try:
        data = request.get_json()
        email = data.get('email')
        
        if not email or not validate_email(email):
            return jsonify({'message': 'Valid email is required'}), 400
        
        # In a real application, you would save this to a newsletter table
        # For now, we'll just return a success message
        return jsonify({'message': 'Successfully subscribed to newsletter'}), 200
        
    except Exception as e:
        return jsonify({'message': 'Subscription failed', 'error': str(e)}), 500

# Statistics endpoint for dashboard
@app.route('/api/admin/stats', methods=['GET'])
@jwt_required()
@admin_required
def get_admin_stats():
    try:
        # Get various statistics
        total_users = User.query.count()
        total_products = Product.query.filter_by(is_active=True).count()
        total_orders = Order.query.count()
        pending_orders = Order.query.filter_by(status='pending').count()
        
        # Revenue calculation (last 30 days)
        thirty_days_ago = datetime.utcnow() - timedelta(days=30)
        recent_revenue = db.session.query(db.func.sum(Order.total_amount)).filter(
            Order.created_at >= thirty_days_ago,
            Order.payment_status == 'paid'
        ).scalar() or 0
        
        # Low stock products
        low_stock_products = Product.query.filter(
            Product.stock_quantity <= 10,
            Product.is_active == True
        ).count()
        
        # Recent orders
        recent_orders = Order.query.order_by(Order.created_at.desc()).limit(5).all()
        
        return jsonify({
            'stats': {
                'total_users': total_users,
                'total_products': total_products,
                'total_orders': total_orders,
                'pending_orders': pending_orders,
                'recent_revenue': float(recent_revenue),
                'low_stock_products': low_stock_products
            },
            'recent_orders': [{
                'id': order.id,
                'user_name': f"{order.user.first_name} {order.user.last_name}",
                'total_amount': float(order.total_amount),
                'status': order.status,
                'created_at': order.created_at.isoformat()
            } for order in recent_orders]
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to get statistics', 'error': str(e)}), 500

# Password reset functionality
@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    try:
        data = request.get_json()
        email = data.get('email')
        
        if not email or not validate_email(email):
            return jsonify({'message': 'Valid email is required'}), 400
        
        user = User.query.filter_by(email=email).first()
        if not user:
            # Don't reveal if email exists or not for security
            return jsonify({'message': 'If the email exists, you will receive password reset instructions'}), 200
        
        # In a real application, you would:
        # 1. Generate a secure token
        # 2. Save it to the database with expiration
        # 3. Send an email with reset link
        # For demo purposes, we'll just return success
        
        return jsonify({'message': 'If the email exists, you will receive password reset instructions'}), 200
        
    except Exception as e:
        return jsonify({'message': 'Password reset request failed', 'error': str(e)}), 500

# Wishlist functionality
@app.route('/api/wishlist', methods=['GET'])
@jwt_required()
def get_wishlist():
    # Placeholder for wishlist functionality
    return jsonify({'wishlist': [], 'message': 'Wishlist feature coming soon'}), 200

@app.route('/api/wishlist', methods=['POST'])
@jwt_required()
def add_to_wishlist():
    # Placeholder for wishlist functionality
    return jsonify({'message': 'Wishlist feature coming soon'}), 200

# Product reviews (placeholder)
@app.route('/api/products/<int:product_id>/reviews', methods=['GET'])
def get_product_reviews(product_id):
    # Placeholder for reviews functionality
    return jsonify({'reviews': [], 'message': 'Reviews feature coming soon'}), 200

@app.route('/api/products/<int:product_id>/reviews', methods=['POST'])
@jwt_required()
def add_product_review(product_id):
    # Placeholder for reviews functionality
    return jsonify({'message': 'Reviews feature coming soon'}), 200

# Inventory management
@app.route('/api/admin/products/<int:product_id>/stock', methods=['PUT'])
@jwt_required()
@admin_required
def update_product_stock(product_id):
    try:
        data = request.get_json()
        new_stock = data.get('stock_quantity')
        
        if new_stock is None or new_stock < 0:
            return jsonify({'message': 'Valid stock quantity is required'}), 400
        
        product = Product.query.get_or_404(product_id)
        product.stock_quantity = new_stock
        
        db.session.commit()
        
        return jsonify({'message': 'Stock updated successfully'}), 200
        
    except Exception as e:
        return jsonify({'message': 'Failed to update stock', 'error': str(e)}), 500

# Bulk operations for admin
@app.route('/api/admin/products/bulk-update', methods=['PUT'])
@jwt_required()
@admin_required
def bulk_update_products():
    try:
        data = request.get_json()
        product_updates = data.get('products', [])
        
        for update in product_updates:
            product_id = update.get('id')
            if not product_id:
                continue
                
            product = Product.query.get(product_id)
            if product:
                if 'price' in update:
                    product.price = update['price']
                if 'stock_quantity' in update:
                    product.stock_quantity = update['stock_quantity']
                if 'is_active' in update:
                    product.is_active = update['is_active']
        
        db.session.commit()
        
        return jsonify({'message': f'Updated {len(product_updates)} products successfully'}), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'message': 'Bulk update failed', 'error': str(e)}), 500

# Export data for admin
@app.route('/api/admin/export/orders', methods=['GET'])
@jwt_required()
@admin_required
def export_orders():
    try:
        # Get date range from query parameters
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        query = Order.query
        
        if start_date:
            query = query.filter(Order.created_at >= datetime.fromisoformat(start_date))
        if end_date:
            query = query.filter(Order.created_at <= datetime.fromisoformat(end_date))
        
        orders = query.order_by(Order.created_at.desc()).all()
        
        # In a real application, you would generate a CSV or Excel file
        # For now, return JSON data
        export_data = [{
            'order_id': order.id,
            'customer_name': f"{order.user.first_name} {order.user.last_name}",
            'customer_email': order.user.email,
            'total_amount': float(order.total_amount),
            'status': order.status,
            'payment_status': order.payment_status,
            'created_at': order.created_at.isoformat(),
            'items_count': len(order.items)
        } for order in orders]
        
        return jsonify({
            'orders': export_data,
            'total_count': len(export_data),
            'export_date': datetime.utcnow().isoformat()
        }), 200
        
    except Exception as e:
        return jsonify({'message': 'Export failed', 'error': str(e)}), 500

# Run the application
if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)